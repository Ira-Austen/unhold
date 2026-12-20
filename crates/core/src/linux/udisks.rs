use crate::model::{DeviceKind, RemovableDevice, UnholdError};
use std::collections::HashMap;
use std::ffi::CString;
use std::path::PathBuf;
use std::time::Duration;
use zbus::blocking::connection::Builder as ConnectionBuilder;
use zbus::blocking::fdo::ObjectManagerProxy;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const UDISKS2_SERVICE: &str = "org.freedesktop.UDisks2";
const UDISKS2_PATH: &str = "/org/freedesktop/UDisks2";
const IFACE_DRIVE: &str = "org.freedesktop.UDisks2.Drive";
const IFACE_BLOCK: &str = "org.freedesktop.UDisks2.Block";
const IFACE_FILESYSTEM: &str = "org.freedesktop.UDisks2.Filesystem";

#[derive(Debug, Clone)]
pub(crate) struct PartitionInfo {
    pub device_node: PathBuf,
    pub fs_type: String,
}

#[derive(Debug, Clone)]
pub(crate) struct DriveInfo {
    pub drive_path: String,
    pub device_node: Option<PathBuf>,
    pub filesystem_paths: Vec<String>,
    pub partitions: Vec<PartitionInfo>,
    pub mount_points: Vec<PathBuf>,
    pub optical: bool,
    pub ejectable: bool,
    pub can_power_off: bool,
}

/// 通过纯 Rust zbus 查询 org.freedesktop.UDisks2 枚举外置设备（多分区移动硬盘自动聚合）
pub fn list_removable_devices() -> Result<Vec<RemovableDevice>, UnholdError> {
    let conn = Connection::system()
        .map_err(|e| UnholdError::System(format!("连接系统 D-Bus 失败: {e}")))?;
    let manager = ObjectManagerProxy::builder(&conn)
        .destination(UDISKS2_SERVICE)
        .map_err(|e| UnholdError::System(e.to_string()))?
        .path(UDISKS2_PATH)
        .map_err(|e| UnholdError::System(e.to_string()))?
        .build()
        .map_err(|e| UnholdError::System(format!("构建 UDisks2 ObjectManager 失败: {e}")))?;

    let objects = manager
        .get_managed_objects()
        .map_err(|e| UnholdError::System(format!("调用 UDisks2.GetManagedObjects 失败: {e}")))?;

    // 第一遍：收集外置 Drive 对象
    struct RawDrive {
        path: String,
        detected: u64,
        vendor: String,
        model: String,
        bus: String,
        removable: bool,
        optical: bool,
        media_available: bool,
        ejectable: bool,
        can_power_off: bool,
        size: u64,
        block_size: u64,
        block_name: Option<String>,
        mount_points: Vec<PathBuf>,
        labels: Vec<String>,
        fs_types: Vec<String>,
    }

    let mut drives: HashMap<String, RawDrive> = HashMap::new();

    for (obj_path, ifaces) in &objects {
        let Some(props) = find_iface(ifaces, IFACE_DRIVE) else {
            continue;
        };
        let removable = get_bool(props, "Removable") || get_bool(props, "MediaRemovable");
        let bus = get_string(props, "ConnectionBus");
        let optical = get_bool(props, "Optical");

        if !removable && !bus.eq_ignore_ascii_case("usb") && !optical {
            continue;
        }

        drives.insert(
            obj_path.to_string(),
            RawDrive {
                path: obj_path.to_string(),
                detected: get_u64(props, "TimeMediaDetected").max(get_u64(props, "TimeDetected")),
                vendor: get_string(props, "Vendor"),
                model: get_string(props, "Model"),
                bus,
                removable,
                optical,
                media_available: get_bool(props, "MediaAvailable"),
                ejectable: get_bool(props, "Ejectable"),
                can_power_off: get_bool(props, "CanPowerOff"),
                size: get_u64(props, "Size"),
                block_size: 0,
                block_name: None,
                mount_points: Vec::new(),
                labels: Vec::new(),
                fs_types: Vec::new(),
            },
        );
    }

    // 第二遍：将同一 Drive 下的所有 Block / Filesystem 挂载点聚合到一个设备卡片
    for (_obj_path, ifaces) in &objects {
        let Some(block_props) = find_iface(ifaces, IFACE_BLOCK) else {
            continue;
        };
        let Some(drive_ref) = get_object_path(block_props, "Drive") else {
            continue;
        };
        let Some(drive) = drives.get_mut(&drive_ref) else {
            continue;
        };

        let dev_node = get_byte_path(block_props, "Device");
        let blk_size = get_u64(block_props, "Size");
        if blk_size > drive.block_size {
            drive.block_size = blk_size;
        }
        let label = get_string(block_props, "IdLabel");
        if !label.is_empty() && !drive.labels.contains(&label) {
            drive.labels.push(label);
        }
        let fs_type = get_string(block_props, "IdType");
        if !fs_type.is_empty() && !drive.fs_types.contains(&fs_type) {
            drive.fs_types.push(fs_type);
        }

        // 取整盘块设备名（如 "/dev/sdb" -> "sdb"），用于 /sys/block/<dev>/stat 写流量检测
        if let Some(node) = dev_node {
            if let Some(name) = node.strip_prefix("/dev/") {
                let is_whole_disk = !has_iface(ifaces, "org.freedesktop.UDisks2.Partition");
                if is_whole_disk || drive.block_name.is_none() {
                    drive.block_name = Some(name.to_string());
                }
            }
        }

        if let Some(fs_props) = find_iface(ifaces, IFACE_FILESYSTEM) {
            for mp in get_mount_points(fs_props) {
                if !drive.mount_points.contains(&mp) {
                    drive.mount_points.push(mp);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(drives.len());
    for mut d in drives.into_values() {
        d.labels.sort();
        d.fs_types.sort();
        d.mount_points.sort();
        let kind = if d.optical {
            DeviceKind::OpticalDrive
        } else if d.bus.eq_ignore_ascii_case("sdio") {
            DeviceKind::CardReader
        } else if d.bus.eq_ignore_ascii_case("usb") && !d.removable {
            DeviceKind::ExternalDisk
        } else if d.bus.eq_ignore_ascii_case("usb") {
            DeviceKind::UsbFlash
        } else {
            DeviceKind::Unknown
        };

        let fallback_size = if d.optical && !d.media_available {
            0
        } else if d.size > 0 {
            d.size
        } else {
            d.block_size
        };
        let (total_bytes, available_bytes, is_read_only) =
            compute_mount_space(&d.mount_points, fallback_size);
        let hardware_name = [d.vendor.trim(), d.model.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let file_system = (!d.fs_types.is_empty()).then(|| d.fs_types.join(", "));
        let model = (!hardware_name.is_empty()).then_some(hardware_name.clone());
        let display_name = match (d.labels.first(), hardware_name.is_empty()) {
            (Some(label), false) => format!("{label} · {hardware_name}"),
            (Some(label), true) => label.clone(),
            (None, false) => hardware_name,
            (None, true) => format!(
                "{} ({})",
                kind.label_zh(),
                d.block_name.as_deref().unwrap_or(&d.path)
            ),
        };

        out.push(RemovableDevice {
            id: d.path,
            identity: (d.detected > 0).then(|| d.detected.to_string()),
            display_name,
            mount_points: d.mount_points,
            block_device: d.block_name,
            file_system,
            model,
            kind,
            total_bytes,
            available_bytes,
            is_read_only: is_read_only || (d.optical && total_bytes > 0 && available_bytes == 0),
            can_eject_media: d.optical && d.ejectable,
            can_power_off: !d.optical && d.can_power_off,
        });
    }

    out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    Ok(out)
}

pub(crate) fn find_drive_info(device: &RemovableDevice) -> Result<DriveInfo, UnholdError> {
    let conn = Connection::system()
        .map_err(|e| UnholdError::System(format!("连接系统 D-Bus 失败: {e}")))?;
    let manager = ObjectManagerProxy::builder(&conn)
        .destination(UDISKS2_SERVICE)
        .map_err(|e| UnholdError::System(e.to_string()))?
        .path(UDISKS2_PATH)
        .map_err(|e| UnholdError::System(e.to_string()))?
        .build()
        .map_err(|e| UnholdError::System(e.to_string()))?;

    let objects = manager
        .get_managed_objects()
        .map_err(|e| UnholdError::System(e.to_string()))?;

    let mut info = DriveInfo {
        drive_path: device.id.clone(),
        device_node: device
            .block_device
            .as_ref()
            .map(|b| PathBuf::from(format!("/dev/{b}"))),
        filesystem_paths: Vec::new(),
        partitions: Vec::new(),
        mount_points: Vec::new(),
        optical: device.kind == DeviceKind::OpticalDrive,
        ejectable: device.can_eject_media,
        can_power_off: device.can_power_off,
    };

    let mut found_drive = false;
    for (obj_path, ifaces) in &objects {
        if obj_path.as_str() == device.id
            && let Some(props) = find_iface(ifaces, IFACE_DRIVE)
        {
            let detected = get_u64(props, "TimeMediaDetected").max(get_u64(props, "TimeDetected"));
            if device.identity != (detected > 0).then(|| detected.to_string()) {
                return Err(UnholdError::NotFound("介质已更换，请刷新".into()));
            }
            found_drive = true;
            info.optical = get_bool(props, "Optical");
            info.ejectable = get_bool(props, "Ejectable");
            info.can_power_off = get_bool(props, "CanPowerOff");
        }
    }

    for (obj_path, ifaces) in &objects {
        let Some(block_props) = find_iface(ifaces, IFACE_BLOCK) else {
            continue;
        };
        let Some(drive_ref) = get_object_path(block_props, "Drive") else {
            continue;
        };
        if drive_ref != device.id {
            continue;
        }
        let part_node = get_byte_path(block_props, "Device");
        let fs_type = get_string(block_props, "IdType");
        if let Some(ref node) = part_node {
            if !has_iface(ifaces, "org.freedesktop.UDisks2.Partition") {
                info.device_node = Some(PathBuf::from(node));
            }
        }
        if let Some(fs_props) = find_iface(ifaces, IFACE_FILESYSTEM) {
            let mps = get_mount_points(fs_props);
            if !mps.is_empty() {
                info.filesystem_paths.push(obj_path.to_string());
                info.mount_points.extend(mps);
            }
            if let Some(node) = part_node {
                info.partitions.push(PartitionInfo {
                    device_node: PathBuf::from(node),
                    fs_type,
                });
            }
        }
    }

    if !found_drive {
        return Err(UnholdError::NotFound(format!(
            "UDisks2 中未找到设备: {}",
            device.id
        )));
    }
    info.mount_points.sort();
    info.mount_points.dedup();
    if info.mount_points != device.mount_points {
        return Err(UnholdError::NotFound("设备挂载点已变化，请刷新".into()));
    }
    Ok(info)
}

/// 针对刷盘/卸载/断电使用 5 分钟长超时，避免大容量脏页回写时触发 D-Bus 默认 25 秒超时
fn system_conn_long_timeout() -> Result<Connection, UnholdError> {
    ConnectionBuilder::system()
        .map_err(|e| UnholdError::System(format!("连接系统 D-Bus 失败: {e}")))?
        .method_timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| UnholdError::System(format!("建立长超时系统 D-Bus 连接失败: {e}")))
}

fn format_partition_label(fs_obj_path: &str) -> String {
    if let Some(dev_name) = fs_obj_path.strip_prefix("/org/freedesktop/UDisks2/block_devices/")
        && !dev_name.is_empty()
    {
        return format!("/dev/{dev_name}");
    }
    fs_obj_path.to_string()
}

pub(crate) fn unmount_filesystem(fs_obj_path: &str) -> Result<(), UnholdError> {
    let conn = system_conn_long_timeout()?;
    let proxy = Proxy::new(&conn, UDISKS2_SERVICE, fs_obj_path, IFACE_FILESYSTEM)
        .map_err(|e| UnholdError::System(e.to_string()))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let res: zbus::Result<()> = proxy.call("Unmount", &(options,));
    match res {
        Ok(()) => Ok(()),
        Err(e) => {
            let msg = e.to_string();
            let part = format_partition_label(fs_obj_path);
            if msg.contains("DeviceBusy") || msg.contains("target is busy") {
                Err(UnholdError::Busy {
                    message: format!("分区 {part} 正在被使用，无法卸载"),
                    scan: None,
                })
            } else if msg.contains("NotAuthorized") {
                Err(UnholdError::PermissionDenied(format!(
                    "UDisks2 拒绝卸载 {part}（需要授权）"
                )))
            } else {
                Err(UnholdError::System(format!("UDisks2 Unmount 失败: {msg}")))
            }
        }
    }
}

pub(crate) fn mount_filesystem(fs_obj_path: &str) -> Result<String, UnholdError> {
    let conn = system_conn_long_timeout()?;
    let proxy = Proxy::new(&conn, UDISKS2_SERVICE, fs_obj_path, IFACE_FILESYSTEM)
        .map_err(|e| UnholdError::System(e.to_string()))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let mount_path: String = proxy
        .call("Mount", &(options,))
        .map_err(|e| UnholdError::System(format!("UDisks2 Mount 失败: {e}")))?;
    Ok(mount_path)
}

pub(crate) fn drive_eject(drive_obj_path: &str) -> Result<(), UnholdError> {
    let conn = system_conn_long_timeout()?;
    let proxy = Proxy::new(&conn, UDISKS2_SERVICE, drive_obj_path, IFACE_DRIVE)
        .map_err(|e| UnholdError::System(e.to_string()))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let _: () = proxy
        .call("Eject", &(options,))
        .map_err(|e| UnholdError::System(format!("UDisks2 Drive.Eject 失败: {e}")))?;
    Ok(())
}

pub(crate) fn drive_power_off(drive_obj_path: &str) -> Result<(), UnholdError> {
    let conn = system_conn_long_timeout()?;
    let proxy = Proxy::new(&conn, UDISKS2_SERVICE, drive_obj_path, IFACE_DRIVE)
        .map_err(|e| UnholdError::System(e.to_string()))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let _: () = proxy
        .call("PowerOff", &(options,))
        .map_err(|e| UnholdError::System(format!("UDisks2 Drive.PowerOff 失败: {e}")))?;
    Ok(())
}

fn compute_mount_space(mounts: &[PathBuf], fallback_size: u64) -> (u64, u64, bool) {
    let mut total = 0u64;
    let mut avail = 0u64;
    let mut mounted_count = 0usize;
    let mut rdonly_count = 0usize;
    for mp in mounts {
        if let Ok(cstr) = CString::new(mp.to_string_lossy().as_bytes()) {
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::statvfs(cstr.as_ptr(), &mut stat) };
            if rc == 0 {
                // 部分 iso9660/udf 挂载点 f_frsize 为 0，需回退到 f_bsize
                let unit = if stat.f_frsize > 0 {
                    stat.f_frsize as u64
                } else {
                    stat.f_bsize as u64
                };
                let mp_total = (stat.f_blocks as u64).saturating_mul(unit);
                let mp_avail = (stat.f_bavail as u64).saturating_mul(unit).min(mp_total);
                total = total.saturating_add(mp_total);
                avail = avail.saturating_add(mp_avail);
                mounted_count += 1;
                if (stat.f_flag & (libc::ST_RDONLY as libc::c_ulong)) != 0 {
                    rdonly_count += 1;
                }
            }
        }
    }
    let all_read_only = mounted_count > 0 && rdonly_count == mounted_count;
    if total == 0 {
        (fallback_size, 0, all_read_only)
    } else {
        (total, avail.min(total), all_read_only)
    }
}

fn find_iface<'a>(
    ifaces: &'a HashMap<zbus::names::OwnedInterfaceName, HashMap<String, OwnedValue>>,
    name: &str,
) -> Option<&'a HashMap<String, OwnedValue>> {
    ifaces
        .iter()
        .find(|(k, _)| k.as_str() == name)
        .map(|(_, v)| v)
}

fn has_iface(
    ifaces: &HashMap<zbus::names::OwnedInterfaceName, HashMap<String, OwnedValue>>,
    name: &str,
) -> bool {
    ifaces.keys().any(|k| k.as_str() == name)
}

fn get_bool(props: &HashMap<String, OwnedValue>, key: &str) -> bool {
    props
        .get(key)
        .and_then(|v| bool::try_from(v).ok())
        .unwrap_or(false)
}

fn get_u64(props: &HashMap<String, OwnedValue>, key: &str) -> u64 {
    props
        .get(key)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0)
}

fn get_string(props: &HashMap<String, OwnedValue>, key: &str) -> String {
    props
        .get(key)
        .and_then(|v| <&str>::try_from(v).ok())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn get_object_path(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    props
        .get(key)
        .and_then(|v| OwnedObjectPath::try_from(v.clone()).ok())
        .map(|p| p.to_string())
        .filter(|s| s != "/")
}

fn get_byte_path(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    let raw: Vec<u8> = props.get(key)?.clone().try_into().ok()?;
    let trimmed = raw.split(|&b| b == 0).next().unwrap_or(&raw);
    let s = String::from_utf8_lossy(trimmed).into_owned();
    if s.is_empty() { None } else { Some(s) }
}

fn get_mount_points(props: &HashMap<String, OwnedValue>) -> Vec<PathBuf> {
    let Some(val) = props.get("MountPoints") else {
        return Vec::new();
    };
    let Ok(arrays): Result<Vec<Vec<u8>>, _> = val.clone().try_into() else {
        return Vec::new();
    };
    arrays
        .into_iter()
        .filter_map(|raw| {
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(&raw);
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(String::from_utf8_lossy(trimmed).into_owned()))
            }
        })
        .collect()
}
