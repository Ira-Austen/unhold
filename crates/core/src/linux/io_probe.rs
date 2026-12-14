use crate::linux_parsers::{parse_proc_meminfo_dirty_bytes, parse_sys_block_stat};
use crate::model::{IoProbeSample, RemovableDevice, UnholdError};
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

const SECTOR_BYTES: u64 = 512;

/// 读取 /sys/block/<dev>/stat 检测设备写速率与在途 I/O（完全免 root），同时附带系统待落盘脏页大小
pub fn probe_device_write(
    device: &RemovableDevice,
    duration_ms: u64,
) -> Result<IoProbeSample, UnholdError> {
    probe_devices_write(std::slice::from_ref(device), duration_ms)
        .into_iter()
        .next()
        .unwrap_or_else(|| Err(UnholdError::NotFound("缺少块设备名".into())))
}

/// 批量采样多个块设备的写速率与在途 I/O（共享同一等待窗口）
pub fn probe_devices_write(
    devices: &[RemovableDevice],
    duration_ms: u64,
) -> Vec<Result<IoProbeSample, UnholdError>> {
    if devices.is_empty() {
        return Vec::new();
    }
    let dur = duration_ms.clamp(100, 5000);
    let initial: Vec<Result<_, UnholdError>> = devices
        .iter()
        .map(|device| {
            let dev_name = device
                .block_device
                .as_deref()
                .ok_or_else(|| UnholdError::NotFound("缺少块设备名".into()))?;
            let stat_path = format!("/sys/block/{}/stat", dev_name.trim_start_matches("/dev/"));
            let (sectors1, inflight1) = read_block_stat(&stat_path)
                .ok_or_else(|| UnholdError::System(format!("无法读取 {stat_path}")))?;
            Ok((stat_path, sectors1, inflight1, Instant::now()))
        })
        .collect();

    if initial.iter().all(Result::is_err) {
        return initial.into_iter().map(|r| Err(r.unwrap_err())).collect();
    }

    thread::sleep(Duration::from_millis(dur));

    let mut samples: Vec<Result<IoProbeSample, UnholdError>> = initial
        .into_iter()
        .map(|first| {
            let (stat_path, sectors1, inflight1, start) = first?;
            let (sectors2, inflight2) = read_block_stat(&stat_path)
                .ok_or_else(|| UnholdError::System(format!("无法读取 {stat_path}")))?;
            let elapsed_ms = start.elapsed().as_millis().max(1) as u64;
            let delta_bytes = sectors2
                .checked_sub(sectors1)
                .ok_or_else(|| UnholdError::System("设备计数器已重置".into()))?
                .saturating_mul(SECTOR_BYTES);
            let write_bps = delta_bytes.saturating_mul(1000) / elapsed_ms;
            // /sys/block/<dev>/stat 的 in_flight 包含读请求与瞬时 syncfs 抖动：
            // 仅当有实际写入字节，或整个采样窗口首尾均持续存在未完成队列时才上报在途 I/O
            let in_flight_io = if write_bps > 0 || (inflight1 > 0 && inflight2 > 0) {
                inflight2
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
        .collect();

    if samples
        .iter()
        .any(|r| matches!(r, Ok(s) if s.write_bytes_per_sec > 0 || s.in_flight_io > 0))
    {
        let dirty = read_pending_dirty_bytes();
        for sample in samples.iter_mut().flatten() {
            if sample.write_bytes_per_sec > 0 || sample.in_flight_io > 0 {
                sample.pending_dirty_bytes = dirty;
            }
        }
    }

    samples
}

fn read_block_stat(path: &str) -> Option<(u64, u64)> {
    let content = fs::read_to_string(path).ok()?;
    parse_sys_block_stat(&content)
}

fn read_pending_dirty_bytes() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .map(|c| parse_proc_meminfo_dirty_bytes(&c))
        .unwrap_or(0)
}
