use crate::linux::udisks;
use crate::model::{EjectOutcome, RemovableDevice, UnholdError};
use std::ffi::CString;
use std::path::Path;

const CDROMEJECT: libc::c_ulong = 0x5309;

/// 仅将目标外置设备挂载点的内核脏页刷入物理磁盘（精准 syncfs，不阻塞其他系统盘）
pub fn flush_device_cache(device: &RemovableDevice) -> Result<(), UnholdError> {
    let info = udisks::find_drive_info(device)?;
    for mp in &info.mount_points {
        let _ = syncfs_mount(mp);
    }
    Ok(())
}

/// 精准刷盘 (syncfs) -> UDisks2 卸载所有分区 -> 光驱弹仓 / USB 硬盘断电（全程免 root）
pub fn flush_and_eject(device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
    let info = udisks::find_drive_info(device)?;

    // 1. 仅针对目标设备的挂载点执行 syncfs，不阻塞整机其他磁盘
    let mut flushed = false;
    for mp in &info.mount_points {
        if syncfs_mount(mp) {
            flushed = true;
        }
    }

    // 2. 通过 UDisks2 依次卸载同一物理盘下的所有已挂载分区
    for fs_path in &info.filesystem_paths {
        udisks::unmount_filesystem(fs_path)?;
    }

    // 3. 硬件弹仓或安全断电
    let mut media_ejected = false;
    let mut powered_off = false;

    if info.optical && info.ejectable {
        match udisks::drive_eject(&info.drive_path) {
            Ok(()) => media_ejected = true,
            Err(err) => {
                tracing::warn!("UDisks2 Drive.Eject 失败，尝试 CDROMEJECT ioctl 兜底: {err}");
                if let Some(ref node) = info.device_node {
                    media_ejected = ioctl_cdrom_eject(node);
                }
            }
        }
    } else if info.can_power_off {
        if let Err(err) = udisks::drive_power_off(&info.drive_path) {
            tracing::warn!("UDisks2 Drive.PowerOff 未完全成功: {err}");
        } else {
            powered_off = true;
        }
    }

    let message = if media_ejected {
        "已刷盘卸载并弹出光驱托盘".into()
    } else if powered_off {
        "已安全刷盘卸载并断开设备供电，现在可以安全拔出硬件".into()
    } else {
        "已安全刷盘并卸载所有分区，现在可以拔出设备".into()
    };

    Ok(EjectOutcome {
        device_id: device.id.clone(),
        flushed,
        unmounted: true,
        media_ejected,
        powered_off,
        message,
    })
}

fn syncfs_mount(mount_point: &Path) -> bool {
    let Ok(cstr) = CString::new(mount_point.to_string_lossy().as_bytes()) else {
        return false;
    };
    let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if fd < 0 {
        return false;
    }
    let rc = unsafe { libc::syncfs(fd) };
    unsafe {
        libc::close(fd);
    }
    rc == 0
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
