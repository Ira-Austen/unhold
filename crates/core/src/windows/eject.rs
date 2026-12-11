use crate::model::{DeviceKind, EjectOutcome, RemovableDevice, UnholdError};
use crate::windows::device::{list_removable_devices, query_device_number};
use crate::windows::{extract_drive_id, from_wide_null, to_wide_null, volume_device_path, OwnedHandle};
use std::ffi::c_void;
use std::thread;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CM_Get_Parent, CM_Request_Device_EjectW, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    CM_DEVNODE_STATUS_FLAGS, CM_PROB, CR_SUCCESS, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
    DN_REMOVABLE, HDEVINFO, PNP_VETO_TYPE, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, GUID_DEVINTERFACE_CDROM, GUID_DEVINTERFACE_DISK,
    IOCTL_STORAGE_EJECT_MEDIA, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
};

/// 仅对目标卷执行 FlushFileBuffers 将系统缓存刷入物理磁盘
pub fn flush_device_cache(device: &RemovableDevice) -> Result<(), UnholdError> {
    let Some(drive_id) = extract_drive_id(&device.id).or_else(|| {
        device
            .mount_points
            .first()
            .and_then(|p| extract_drive_id(&p.to_string_lossy()))
    }) else {
        return Ok(());
    };
    let vol_path = to_wide_null(volume_device_path(&drive_id));
    if let Some(handle) = unsafe {
        CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)
    {
        unsafe {
            let _ = FlushFileBuffers(handle.raw());
        }
    }
    Ok(())
}

/// 严格顺序：FlushFileBuffers -> FSCTL_LOCK_VOLUME -> FSCTL_DISMOUNT_VOLUME -> 光驱弹仓 / USB CM_Request_Device_EjectW
pub fn flush_and_eject(device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
    let drive_id = extract_drive_id(&device.id)
        .or_else(|| {
            device
                .mount_points
                .first()
                .and_then(|p| extract_drive_id(&p.to_string_lossy()))
        })
        .ok_or_else(|| UnholdError::NotFound(format!("无法解析目标卷盘符: {}", device.id)))?;

    let dev_num = query_device_number(&drive_id);
    let vol_path = to_wide_null(volume_device_path(&drive_id));

    let vol_handle = unsafe {
        CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)
    .ok_or_else(|| {
        // 光驱无盘或已被拔出时可能打不开卷
        UnholdError::NotFound(format!("无法打开卷 {drive_id}，设备可能已拔出或需要更高权限"))
    })?;

    // 1. 强制刷空内核脏页缓存
    let flushed = unsafe { FlushFileBuffers(vol_handle.raw()) }.is_ok();

    // 2. 尝试锁卷（最多短暂重试 3 次，成功即证明 100% 无残留占用）
    let mut locked = false;
    for attempt in 0..3 {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                vol_handle.raw(),
                FSCTL_LOCK_VOLUME,
                None,
                0,
                None,
                0,
                Some(&mut returned),
                None,
            )
        };
        if ok.is_ok() {
            locked = true;
            break;
        }
        if attempt < 2 {
            thread::sleep(Duration::from_millis(120));
        }
    }

    if !locked {
        return Err(UnholdError::Busy {
            message: format!("卷 {drive_id} 仍被其他程序占用，无法锁定卸载"),
            scan: None,
        });
    }

    // 3. 卸载文件系统卷
    let mut returned = 0u32;
    let dismounted = unsafe {
        DeviceIoControl(
            vol_handle.raw(),
            FSCTL_DISMOUNT_VOLUME,
            None,
            0,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .is_ok();

    // 4. 光驱直接物理弹仓
    if device.kind == DeviceKind::OpticalDrive {
        let mut out_bytes = 0u32;
        let ejected = unsafe {
            DeviceIoControl(
                vol_handle.raw(),
                IOCTL_STORAGE_EJECT_MEDIA,
                None,
                0,
                None,
                0,
                Some(&mut out_bytes),
                None,
            )
        }
        .is_ok();
        drop(vol_handle);
        return Ok(EjectOutcome {
            device_id: drive_id,
            flushed,
            unmounted: dismounted,
            media_ejected: ejected,
            powered_off: false,
            message: if ejected {
                "已刷盘并弹出光驱托盘".into()
            } else {
                "已卸载光驱卷，但硬件未响应弹仓指令".into()
            },
        });
    }

    // U 盘 / 移动硬盘：若同一物理磁盘存在多个分区（如移动硬盘多分区），先一并刷盘锁卷并卸载，防止 PnP 否决
    let mut extra_handles = Vec::new();
    if let Some(sdn) = dev_num {
        if let Ok(all_devs) = list_removable_devices() {
            for sibling in all_devs {
                if sibling.id.eq_ignore_ascii_case(&drive_id) {
                    continue;
                }
                if let Some(sib_sdn) = query_device_number(&sibling.id) {
                    if sib_sdn.DeviceNumber == sdn.DeviceNumber
                        && sib_sdn.DeviceType == sdn.DeviceType
                    {
                        match flush_lock_dismount_volume(&sibling.id) {
                            Ok(h) => extra_handles.push(h),
                            Err(UnholdError::Busy { message, .. }) => {
                                return Err(UnholdError::Busy {
                                    message: format!("同一物理磁盘上的其他分区 {} 仍被占用：{message}", sibling.id),
                                    scan: None,
                                });
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
    }

    // 先关闭所有卷句柄，释放我们对卷自身的引用，再触发 PnP 安全删除硬件
    drop(extra_handles);
    drop(vol_handle);

    let mut powered_off = false;
    if let Some(sdn) = dev_num {
        match eject_pnp_device_by_number(sdn.DeviceNumber, device.kind) {
            Ok(()) => powered_off = true,
            Err(UnholdError::Busy { message, .. }) => {
                return Err(UnholdError::Busy {
                    message,
                    scan: None,
                });
            }
            Err(err) => {
                tracing::warn!("CM_Request_Device_EjectW 未完全成功: {err}");
            }
        }
    }

    Ok(EjectOutcome {
        device_id: drive_id,
        flushed,
        unmounted: dismounted,
        media_ejected: false,
        powered_off,
        message: if powered_off {
            "已安全刷盘并断开设备供电，现在可以安全拔出硬件".into()
        } else {
            "卷已安全刷盘并卸载，现在可以拔出设备".into()
        },
    })
}

fn flush_lock_dismount_volume(drive_id: &str) -> Result<OwnedHandle, UnholdError> {
    let vol_path = to_wide_null(volume_device_path(drive_id));
    let vol_handle = unsafe {
        CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)
    .ok_or_else(|| UnholdError::NotFound(format!("无法打开同盘分区 {drive_id}")))?;

    let _ = unsafe { FlushFileBuffers(vol_handle.raw()) };

    let mut locked = false;
    for attempt in 0..2 {
        let mut returned = 0u32;
        if unsafe {
            DeviceIoControl(
                vol_handle.raw(),
                FSCTL_LOCK_VOLUME,
                None,
                0,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .is_ok()
        {
            locked = true;
            break;
        }
        if attempt == 0 {
            thread::sleep(Duration::from_millis(100));
        }
    }

    if !locked {
        return Err(UnholdError::Busy {
            message: format!("分区 {drive_id} 无法锁定"),
            scan: None,
        });
    }

    let mut returned = 0u32;
    let _ = unsafe {
        DeviceIoControl(
            vol_handle.raw(),
            FSCTL_DISMOUNT_VOLUME,
            None,
            0,
            None,
            0,
            Some(&mut returned),
            None,
        )
    };
    Ok(vol_handle)
}

fn eject_pnp_device_by_number(device_number: u32, kind: DeviceKind) -> Result<(), UnholdError> {
    let class_guid = if kind == DeviceKind::OpticalDrive {
        &GUID_DEVINTERFACE_CDROM
    } else {
        &GUID_DEVINTERFACE_DISK
    };

    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            Some(class_guid),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    }
    .map_err(|e| UnholdError::System(format!("SetupDiGetClassDevsW 失败: {e}")))?;

    struct DevInfoGuard(HDEVINFO);
    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    let _guard = DevInfoGuard(dev_info);

    let mut target_devinst: Option<u32> = None;
    let mut index = 0u32;

    loop {
        let mut iface_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        if unsafe {
            SetupDiEnumDeviceInterfaces(dev_info, None, class_guid, index, &mut iface_data)
        }
        .is_err()
        {
            break;
        }
        index += 1;

        let mut required_size = 0u32;
        let _ = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                None,
                0,
                Some(&mut required_size),
                None,
            )
        };
        if required_size == 0 {
            continue;
        }

        let mut detail_buf = vec![0u8; required_size as usize];
        let detail_ptr = detail_buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
        unsafe {
            (*detail_ptr).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        }

        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };

        if unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                Some(detail_ptr),
                required_size,
                None,
                Some(&mut dev_data),
            )
        }
        .is_err()
        {
            continue;
        }

        // 读取接口设备路径并比对 STORAGE_DEVICE_NUMBER
        let path_offset = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
        if detail_buf.len() <= path_offset {
            continue;
        }
        let path_ptr = unsafe { detail_buf.as_ptr().add(path_offset) as *const u16 };
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path_ptr),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
        .ok()
        .and_then(OwnedHandle::new);

        let Some(handle) = handle else {
            continue;
        };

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
        if ok.is_ok() && sdn.DeviceNumber == device_number {
            target_devinst = Some(dev_data.DevInst);
            break;
        }
    }

    let disk_devinst = target_devinst.ok_or_else(|| {
        UnholdError::NotFound(format!("未在 PnP 设备树中找到磁盘 #{device_number}"))
    })?;

    // 向上定位至可移除的 USB 父设备节点（如 USB Mass Storage Device）
    let eject_node = find_removable_ancestor(disk_devinst).unwrap_or(disk_devinst);

    let mut veto_type = PNP_VETO_TYPE::default();
    let mut veto_name = [0u16; 260];
    let cr = unsafe {
        CM_Request_Device_EjectW(
            eject_node,
            Some(&mut veto_type),
            Some(&mut veto_name),
            0,
        )
    };
    if cr == CR_SUCCESS {
        Ok(())
    } else {
        let veto = from_wide_null(&veto_name);
        Err(UnholdError::Busy {
            message: format!(
                "安全删除硬件被系统否决 (CR={:?}, veto={:?}, 原因={})",
                cr.0, veto_type.0, veto
            ),
            scan: None,
        })
    }
}

fn find_removable_ancestor(mut current: u32) -> Option<u32> {
    let mut fallback_parent = None;
    for depth in 0..4 {
        let mut status = CM_DEVNODE_STATUS_FLAGS(0);
        let mut problem = CM_PROB(0);
        let cr = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, current, 0) };
        if cr == CR_SUCCESS && (status.0 & DN_REMOVABLE.0) != 0 {
            return Some(current);
        }
        let mut parent = 0u32;
        if unsafe { CM_Get_Parent(&mut parent, current, 0) } != CR_SUCCESS || parent == 0 {
            break;
        }
        if depth == 0 {
            fallback_parent = Some(parent);
        }
        current = parent;
    }
    fallback_parent
}
