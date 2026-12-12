use crate::linux::udisks;
use crate::model::{EjectOutcome, RemovableDevice, UnholdError};
use crate::mount_cycle::{MountPolicy, with_unmounted};
use std::ffi::CString;
use std::path::Path;

const CDROMEJECT: libc::c_ulong = 0x5309;

/// 仅将目标外置设备挂载点的内核脏页刷入物理磁盘（精准 syncfs，不阻塞其他系统盘）
pub fn flush_device_cache(device: &RemovableDevice) -> Result<(), UnholdError> {
    let info = udisks::find_drive_info(device)?;
    for mp in &info.mount_points {
        syncfs_mount(mp)?;
    }
    Ok(())
}

/// 刷盘后通过 UDisks2 卸载所有分区，按设备能力弹仓或断电。
pub fn flush_and_eject(device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
    let info = udisks::find_drive_info(device)?;

    if info.optical && !info.ejectable {
        return Err(UnholdError::Unsupported("该光驱不支持弹仓".into()));
    }
    // 1. 仅针对目标设备的挂载点执行 syncfs，不阻塞整机其他磁盘
    for mp in &info.mount_points {
        syncfs_mount(mp)?;
    }

    // 2. 通过 UDisks2 依次卸载同一物理盘下的所有已挂载分区
    with_unmounted(
        &info.filesystem_paths,
        MountPolicy::KeepUnmounted,
        udisks::unmount_filesystem,
        |path| udisks::mount_filesystem(path).map(drop),
        || finish_eject(device, &info),
    )
}

fn finish_eject(
    device: &RemovableDevice,
    info: &udisks::DriveInfo,
) -> Result<EjectOutcome, UnholdError> {
    let mut media_ejected = false;
    let mut powered_off = false;

    if info.optical {
        match udisks::drive_eject(&info.drive_path) {
            Ok(()) => media_ejected = true,
            Err(err) => {
                tracing::warn!("UDisks2 Drive.Eject 失败，尝试 CDROMEJECT ioctl 兜底: {err}");
                if let Some(ref node) = info.device_node {
                    media_ejected = ioctl_cdrom_eject(node);
                }
                if !media_ejected {
                    return Err(err);
                }
            }
        }
    } else if info.can_power_off {
        udisks::drive_power_off(&info.drive_path)?;
        powered_off = true;
    }

    let message = if media_ejected {
        "已刷盘卸载并弹出光驱托盘".into()
    } else if powered_off {
        "已安全刷盘卸载并断开设备供电，现在可以安全拔出硬件".into()
    } else {
        "已刷盘并卸载所有分区，设备未断电".into()
    };

    Ok(EjectOutcome {
        device_id: device.id.clone(),
        flushed: true,
        unmounted: true,
        media_ejected,
        powered_off,
        message,
    })
}

fn syncfs_mount(mount_point: &Path) -> Result<(), UnholdError> {
    use std::os::fd::AsRawFd;
    let error = |e| UnholdError::System(format!("挂载点 {} 刷盘失败，{e}", mount_point.display()));
    let dir = std::fs::File::open(mount_point).map_err(error)?;
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn ioctl_cdrom_eject(dev_node: &Path) -> bool {
    let Ok(cstr) = CString::new(dev_node.to_string_lossy().as_bytes()) else {
        return false;
    };
    let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
    if fd < 0 {
        return false;
    }
    let rc = unsafe { libc::ioctl(fd, CDROMEJECT as _) };
    unsafe {
        libc::close(fd);
    }
    rc == 0
}
