use crate::model::{DeviceKind, EjectOutcome, RemovableDevice, UnholdError};
use crate::windows::device::{
    block_device_path, list_removable_devices, query_device_number_by_handle,
};
use crate::windows::{OwnedHandle, from_wide_null, to_wide_null, volume_device_path};
use std::thread;
use std::time::Duration;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_Get_Parent, CM_PROB,
    CM_Request_Device_EjectW, CR_SUCCESS, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, DN_REMOVABLE,
    HDEVINFO, PNP_VETO_TYPE, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FlushFileBuffers, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_EJECT_MEDIA,
};
use windows::core::PCWSTR;

fn open_flushed(
    drive_id: &str,
    device: &RemovableDevice,
) -> Result<(OwnedHandle, u32), UnholdError> {
    let path = to_wide_null(volume_device_path(drive_id));
    let raw = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|err| UnholdError::PermissionDenied(format!("无法打开卷 {drive_id}，{err}")))?;
    let handle = OwnedHandle::new(raw).ok_or_else(|| UnholdError::NotFound(drive_id.into()))?;
    // 核对即将刷盘、锁定的卷句柄，避免重新打开盘符时操作到另一块盘。
    let number = query_device_number_by_handle(&handle)
        .ok_or_else(|| UnholdError::NotFound(format!("无法确定 {drive_id} 的设备号")))?
        .DeviceNumber;
    if device.block_device.as_deref() != Some(block_device_path(device.kind, number).as_str()) {
        return Err(UnholdError::NotFound(format!(
            "卷 {drive_id} 的设备号已变化或无法确认，请刷新"
        )));
    }
    unsafe { FlushFileBuffers(handle.raw()) }
        .map_err(|e| UnholdError::System(format!("卷 {drive_id} 刷盘失败，{e}")))?;
    Ok((handle, number))
}

pub fn flush_device_cache(device: &RemovableDevice) -> Result<(), UnholdError> {
    open_flushed(&device.id, device).map(drop)
}

fn volume_control(handle: &OwnedHandle, code: u32) -> windows::core::Result<()> {
    let mut returned = 0;
    unsafe {
        DeviceIoControl(
            handle.raw(),
            code,
            None,
            0,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
}

/// 所有相关卷成功刷盘并锁定后，才开始逐卷卸载。
pub fn flush_and_eject(device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
    let optical = device.kind == DeviceKind::OpticalDrive;
    let (handle, number) = open_flushed(&device.id, device)?;
    let mut volumes = vec![(device.id.clone(), handle)];
    if !optical {
        for sibling in list_removable_devices()? {
            if sibling.id == device.id || sibling.kind == DeviceKind::OpticalDrive {
                continue;
            }
            if sibling.block_device == device.block_device {
                let (handle, _) = open_flushed(&sibling.id, device)?;
                volumes.push((sibling.id, handle));
            }
        }
    }

    for (id, handle) in &volumes {
        for attempt in 0..3 {
            if volume_control(handle, FSCTL_LOCK_VOLUME).is_ok() {
                break;
            }
            if attempt == 2 {
                return Err(UnholdError::Busy {
                    message: format!("卷 {id} 无法锁定"),
                    scan: None,
                });
            }
            thread::sleep(Duration::from_millis(120));
        }
    }
    for (id, handle) in &volumes {
        volume_control(handle, FSCTL_DISMOUNT_VOLUME)
            .map_err(|e| UnholdError::System(format!("卷 {id} 卸载失败，请勿拔出。{e}")))?;
    }
    let volume_count = volumes.len();
    if optical {
        volume_control(&volumes[0].1, IOCTL_STORAGE_EJECT_MEDIA)
            .map_err(|e| UnholdError::System(format!("卷 {} 已卸载，弹仓失败。{e}", device.id)))?;
    } else {
        drop(volumes);
        eject_pnp_device_by_number(number)?;
    }
    Ok(EjectOutcome {
        device_id: device.id.clone(),
        flushed: true,
        unmounted: true,
        media_ejected: optical,
        powered_off: !optical,
        message: if optical {
            "已刷盘卸载并弹出光驱托盘".into()
        } else {
            format!("已刷盘卸载 {volume_count} 个卷，系统已安全移除设备")
        },
    })
}

fn eject_pnp_device_by_number(device_number: u32) -> Result<(), UnholdError> {
    let class_guid = &GUID_DEVINTERFACE_DISK;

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

        if query_device_number_by_handle(&handle)
            .is_some_and(|sdn| sdn.DeviceNumber == device_number)
        {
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
        CM_Request_Device_EjectW(eject_node, Some(&mut veto_type), Some(&mut veto_name), 0)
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
    for _ in 0..4 {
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
        current = parent;
    }
    None
}
