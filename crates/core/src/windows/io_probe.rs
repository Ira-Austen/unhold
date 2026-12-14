use crate::model::{IoProbeSample, RemovableDevice, UnholdError};
use crate::windows::{OwnedHandle, extract_drive_id, to_wide_null, volume_device_path};
use std::collections::HashMap;
use std::ffi::c_void;
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};
use windows::Win32::System::Threading::{
    GetProcessIoCounters, IO_COUNTERS, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::PCWSTR;

/// 采样指定可移动设备在 duration_ms 内的写入速率与队列深度
pub fn probe_device_write(
    device: &RemovableDevice,
    duration_ms: u64,
) -> Result<IoProbeSample, UnholdError> {
    probe_devices_write(std::slice::from_ref(device), duration_ms)
        .into_iter()
        .next()
        .unwrap_or_else(|| Err(UnholdError::Unsupported("无法读取设备写入计数器".into())))
}

/// 批量采样多个可移动设备的写入速率与队列深度（单次窗口等待，避免设备越多刷新越慢）
pub fn probe_devices_write(
    devices: &[RemovableDevice],
    duration_ms: u64,
) -> Vec<Result<IoProbeSample, UnholdError>> {
    if devices.is_empty() {
        return Vec::new();
    }
    let dur = duration_ms.clamp(100, 5000);
    let initial: Vec<_> = devices
        .iter()
        .map(|device| {
            candidate_perf_paths(device)
                .iter()
                .find_map(|p| query_disk_perf(p))
                .map(|sample| (sample, Instant::now()))
        })
        .collect();

    if initial.iter().all(Option::is_none) {
        return devices
            .iter()
            .map(|_| Err(UnholdError::Unsupported("无法读取设备写入计数器".into())))
            .collect();
    }

    thread::sleep(Duration::from_millis(dur));

    initial
        .into_iter()
        .map(|first| {
            let Some(((path_used, bytes1, queue1), start)) = first else {
                return Err(UnholdError::Unsupported("无法读取设备写入计数器".into()));
            };
            let (_, bytes2, queue2) = query_disk_perf(&path_used)
                .ok_or_else(|| UnholdError::System("设备写入复查失败".into()))?;
            let elapsed_ms = start.elapsed().as_millis().max(1) as u64;
            let delta_bytes = bytes2
                .checked_sub(bytes1)
                .ok_or_else(|| UnholdError::System("设备计数器已重置".into()))?;
            let write_bps = delta_bytes.saturating_mul(1000) / elapsed_ms;
            // QueueDepth 包含读请求与瞬时刷盘队列：仅当有实际写速率，或采样首尾均持续挂起队列时才上报
            let in_flight_io = if write_bps > 0 || (queue1 > 0 && queue2 > 0) {
                queue2 as u64
            } else {
                0
            };
            Ok(IoProbeSample {
                write_bytes_per_sec: write_bps,
                in_flight_io,
                sample_duration_ms: elapsed_ms,
                pending_dirty_bytes: 0,
            })
        })
        .collect()
}

fn candidate_perf_paths(device: &RemovableDevice) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(drive_id) = extract_drive_id(&device.id) {
        paths.push(volume_device_path(&drive_id));
    }
    for mp in &device.mount_points {
        if let Some(drive_id) = extract_drive_id(&mp.to_string_lossy()) {
            let vp = volume_device_path(&drive_id);
            if !paths.contains(&vp) {
                paths.push(vp);
            }
        }
    }
    if let Some(ref blk) = device.block_device
        && !paths.contains(blk)
    {
        paths.push(blk.clone());
    }
    paths
}

fn query_disk_perf(device_path: &str) -> Option<(String, u64, u32)> {
    let wide = to_wide_null(device_path);
    // 先尝试 0 访问权限（免管理员），失败再尝试 FILE_GENERIC_READ
    let handle = open_device_for_query(&wide, 0)
        .or_else(|| open_device_for_query(&wide, FILE_GENERIC_READ.0))?;

    let mut perf = DISK_PERFORMANCE::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_DISK_PERFORMANCE,
            None,
            0,
            Some(&mut perf as *mut _ as *mut c_void),
            std::mem::size_of::<DISK_PERFORMANCE>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() && returned as usize >= std::mem::size_of::<DISK_PERFORMANCE>() {
        let written = u64::try_from(perf.BytesWritten).ok()?;
        Some((device_path.to_string(), written, perf.QueueDepth))
    } else {
        None
    }
}

fn open_device_for_query(wide: &[u16], access: u32) -> Option<OwnedHandle> {
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
    .and_then(OwnedHandle::new)
}

/// 批量采样多个进程的实时写字节速率 (GetProcessIoCounters)
pub(crate) fn sample_processes_write_bps(pids: &[u32], duration_ms: u64) -> HashMap<u32, u64> {
    let mut result = HashMap::new();
    if pids.is_empty() {
        return result;
    }

    let mut handles: Vec<(u32, OwnedHandle, u64)> = Vec::with_capacity(pids.len());
    for &pid in pids {
        if let Some(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .ok()
            .and_then(OwnedHandle::new)
            && let Some(w1) = read_process_write_bytes(&h)
        {
            handles.push((pid, h, w1));
        }
    }

    if handles.is_empty() {
        return result;
    }

    let start = Instant::now();
    thread::sleep(Duration::from_millis(duration_ms.clamp(50, 1000)));
    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;

    for (pid, h, w1) in handles {
        if let Some(w2) = read_process_write_bytes(&h) {
            let delta = w2.saturating_sub(w1);
            result.insert(pid, delta.saturating_mul(1000) / elapsed_ms);
        }
    }

    result
}

fn read_process_write_bytes(handle: &OwnedHandle) -> Option<u64> {
    let mut counters = IO_COUNTERS::default();
    let ok = unsafe { GetProcessIoCounters(handle.raw(), &mut counters) };
    if ok.is_ok() {
        Some(counters.WriteTransferCount)
    } else {
        None
    }
}
