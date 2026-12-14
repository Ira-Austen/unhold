use crate::model::{DeviceKind, RemovableDevice, UnholdError};
use crate::windows::{OwnedHandle, from_wide_null, to_wide_null, volume_device_path};
use std::ffi::c_void;
use std::path::PathBuf;
use windows::Win32::Storage::FileSystem::{
    BusType1394, BusTypeMmc, BusTypeSd, BusTypeUsb, CreateFileW, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDriveTypeW,
    GetLogicalDriveStringsW, GetVolumeInformationW, OPEN_EXISTING, QueryDosDeviceW,
    STORAGE_BUS_TYPE,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty,
};
use windows::core::PCWSTR;

const DRIVE_REMOVABLE_TYPE: u32 = 2;
const DRIVE_FIXED_TYPE: u32 = 3;
const DRIVE_CDROM_TYPE: u32 = 5;

#[derive(Debug, Default)]
struct StorageDescriptorInfo {
    bus_type: i32,
    removable_media: bool,
    vendor_product: String,
}

/// 枚举当前所有可移动外设（U 盘、USB/Thunderbolt 移动硬盘、光驱、读卡器）
pub fn list_removable_devices() -> Result<Vec<RemovableDevice>, UnholdError> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    if len == 0 {
        return Err(UnholdError::System(
            "无法枚举逻辑盘符 (GetLogicalDriveStringsW)".into(),
        ));
    }
    if len as usize > buf.len() {
        buf.resize(len as usize + 1, 0);
        let _ = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    }

    let mut devices = Vec::new();
    let mut start = 0usize;
    while start < buf.len() && buf[start] != 0 {
        let end = buf[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|p| start + p)
            .unwrap_or(buf.len());
        let root_str = String::from_utf16_lossy(&buf[start..end]);
        start = end + 1;

        if root_str.len() < 2 {
            continue;
        }
        let drive_id = format!("{}:", root_str.chars().next().unwrap().to_ascii_uppercase());
        let root_wide = to_wide_null(&root_str);
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_wide.as_ptr())) };

        if drive_type != DRIVE_REMOVABLE_TYPE
            && drive_type != DRIVE_FIXED_TYPE
            && drive_type != DRIVE_CDROM_TYPE
        {
            continue;
        }

        let desc = query_storage_descriptor(&drive_id).unwrap_or_default();

        // 关键细节：很多 USB 移动硬盘在 Windows 中报告为 DRIVE_FIXED，
        // 必须检查 STORAGE_DEVICE_DESCRIPTOR.BusType！
        let is_usb_or_card = desc.bus_type == BusTypeUsb.0
            || desc.bus_type == BusTypeSd.0
            || desc.bus_type == BusTypeMmc.0
            || desc.bus_type == BusType1394.0;

        if drive_type == DRIVE_FIXED_TYPE && !is_usb_or_card && !desc.removable_media {
            continue;
        }

        let kind = classify_device_kind(drive_type, desc.bus_type, desc.removable_media);
        let (label, identity, file_system, is_read_only) = query_volume_info(&root_str);
        let (total_bytes, available_bytes) = query_disk_space(&root_str);
        let physical_drive =
            query_device_number(&drive_id).map(|num| block_device_path(kind, num.DeviceNumber));

        let display_name = build_display_name(&drive_id, &label, &desc.vendor_product, kind);
        let model = (!desc.vendor_product.trim().is_empty()).then(|| desc.vendor_product.clone());

        devices.push(RemovableDevice {
            id: drive_id,
            identity,
            display_name,
            mount_points: vec![PathBuf::from(&root_str)],
            block_device: physical_drive,
            file_system,
            model,
            kind,
            total_bytes,
            available_bytes,
            is_read_only: is_read_only
                || (kind == DeviceKind::OpticalDrive && total_bytes > 0 && available_bytes == 0),
            can_eject_media: kind == DeviceKind::OpticalDrive,
            can_power_off: kind != DeviceKind::OpticalDrive,
        });
    }

    Ok(devices)
}

fn classify_device_kind(drive_type: u32, bus_type: i32, _removable_media: bool) -> DeviceKind {
    if drive_type == DRIVE_CDROM_TYPE {
        return DeviceKind::OpticalDrive;
    }
    if bus_type == BusTypeSd.0 || bus_type == BusTypeMmc.0 {
        return DeviceKind::CardReader;
    }
    if drive_type == DRIVE_FIXED_TYPE && (bus_type == BusTypeUsb.0 || bus_type == BusType1394.0) {
        return DeviceKind::ExternalDisk;
    }
    if drive_type == DRIVE_REMOVABLE_TYPE {
        return DeviceKind::UsbFlash;
    }
    DeviceKind::Unknown
}

fn build_display_name(
    drive_id: &str,
    label: &str,
    vendor_product: &str,
    kind: DeviceKind,
) -> String {
    let label_trim = label.trim();
    let vp_trim = vendor_product.trim();
    match (label_trim.is_empty(), vp_trim.is_empty()) {
        (false, false) if !label_trim.eq_ignore_ascii_case(vp_trim) => {
            format!("{label_trim} · {vp_trim} ({drive_id})")
        }
        (false, _) => format!("{label_trim} ({drive_id})"),
        (true, false) => format!("{vp_trim} ({drive_id})"),
        (true, true) => format!("{} ({drive_id})", kind.label_zh()),
    }
}

fn query_storage_descriptor(drive_id: &str) -> Option<StorageDescriptorInfo> {
    let vol_path = to_wide_null(volume_device_path(drive_id));
    let handle = unsafe {
        CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            0, // 0 访问权限即可免管理员查询存储属性
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)?;

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };

    let mut out_buf = vec![0u8; 1024];
    let mut returned = 0u32;

    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const c_void),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(out_buf.as_mut_ptr() as *mut c_void),
            out_buf.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err() || (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }

    let desc = unsafe { &*(out_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let vendor = read_c_string_at(&out_buf, desc.VendorIdOffset as usize);
    let product = read_c_string_at(&out_buf, desc.ProductIdOffset as usize);
    let vendor_product = [vendor.trim(), product.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    let bus_type: STORAGE_BUS_TYPE = desc.BusType;
    Some(StorageDescriptorInfo {
        bus_type: bus_type.0,
        removable_media: desc.RemovableMedia,
        vendor_product,
    })
}

fn read_c_string_at(buf: &[u8], offset: usize) -> String {
    if offset == 0 || offset >= buf.len() {
        return String::new();
    }
    let slice = &buf[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub(crate) fn block_device_path(kind: DeviceKind, number: u32) -> String {
    if kind == DeviceKind::OpticalDrive {
        format!(r"\\.\CdRom{number}")
    } else {
        format!(r"\\.\PhysicalDrive{number}")
    }
}

fn query_device_number(drive_id: &str) -> Option<STORAGE_DEVICE_NUMBER> {
    let vol_path = to_wide_null(volume_device_path(drive_id));
    let handle = unsafe {
        CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)?;

    query_device_number_by_handle(&handle)
}

pub(crate) fn query_device_number_by_handle(handle: &OwnedHandle) -> Option<STORAGE_DEVICE_NUMBER> {
    let mut sdn = STORAGE_DEVICE_NUMBER::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            None,
            0,
            Some(&mut sdn as *mut _ as *mut c_void),
            std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            Some(&mut returned),
            None,
        )
    };
    (ok.is_ok() && returned as usize == std::mem::size_of::<STORAGE_DEVICE_NUMBER>()).then_some(sdn)
}

fn query_volume_info(root: &str) -> (String, Option<String>, Option<String>, bool) {
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
    let mut serial = 0u32;
    let mut fs_flags = 0u32;
    let root_wide = to_wide_null(root);
    let mut vol_name = [0u16; 261];
    let mut fs_name = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(root_wide.as_ptr()),
            Some(&mut vol_name),
            Some(&mut serial),
            None,
            Some(&mut fs_flags),
            Some(&mut fs_name),
        )
    };
    if ok.is_ok() {
        let fs = from_wide_null(&fs_name);
        (
            from_wide_null(&vol_name),
            (serial != 0).then(|| format!("{serial:08x}")),
            (!fs.trim().is_empty()).then_some(fs),
            (fs_flags & FILE_READ_ONLY_VOLUME) != 0,
        )
    } else {
        (String::new(), None, None, false)
    }
}

fn query_disk_space(root: &str) -> (u64, u64) {
    let root_wide = to_wide_null(root);
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(root_wide.as_ptr()),
            Some(&mut avail),
            Some(&mut total),
            Some(&mut free),
        )
    };
    if ok.is_ok() {
        (total, avail.min(total))
    } else {
        (0, 0)
    }
}

/// 建立内核设备路径 `\Device\HarddiskVolumeX` -> DOS 盘符 `E:` 的映射表
pub(crate) fn build_dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut target_buf = vec![0u16; 512];

    for letter in b'A'..=b'Z' {
        let dos = format!("{}:", letter as char);
        let dos_wide = to_wide_null(&dos);
        let len = unsafe { QueryDosDeviceW(PCWSTR(dos_wide.as_ptr()), Some(&mut target_buf)) };
        if len > 0 {
            let nt_prefix = from_wide_null(&target_buf[..len as usize]);
            if !nt_prefix.is_empty() {
                map.push((nt_prefix, dos));
            }
        }
    }
    // 较长前缀优先匹配，防止前缀截断误判
    map.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
    map
}

/// 将内核路径 `\Device\HarddiskVolume3\foo.txt` 或 `\\?\E:\foo.txt` 转换为用户可读路径 `E:\foo.txt`
pub(crate) fn normalize_windows_path(raw: &str, dos_map: &[(String, String)]) -> String {
    if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{stripped}");
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return stripped.to_string();
    }
    let raw_lower = raw.to_ascii_lowercase();
    for (nt_prefix, dos_drive) in dos_map {
        let prefix_lower = nt_prefix.to_ascii_lowercase();
        if raw_lower == prefix_lower {
            return format!("{dos_drive}\\");
        }
        if raw_lower.starts_with(&prefix_lower) {
            let rest = &raw[nt_prefix.len()..];
            if rest.starts_with('\\') {
                return format!("{dos_drive}{rest}");
            }
        }
    }
    raw.to_string()
}
