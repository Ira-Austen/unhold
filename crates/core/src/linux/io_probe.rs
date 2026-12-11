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
    let dur = duration_ms.clamp(100, 5000);
    let Some(ref dev_name) = device.block_device else {
        return Ok(IoProbeSample {
            write_bytes_per_sec: 0,
            in_flight_io: 0,
            sample_duration_ms: dur,
            pending_dirty_bytes: 0,
        });
    };

    let clean_name = dev_name.trim_start_matches("/dev/");
    let stat_path = format!("/sys/block/{clean_name}/stat");

    let Some((sectors1, inflight1)) = read_block_stat(&stat_path) else {
        return Ok(IoProbeSample {
            write_bytes_per_sec: 0,
            in_flight_io: 0,
            sample_duration_ms: dur,
            pending_dirty_bytes: 0,
        });
    };

    let start = Instant::now();
    thread::sleep(Duration::from_millis(dur));
    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;

    let Some((sectors2, inflight2)) = read_block_stat(&stat_path) else {
        return Ok(IoProbeSample {
            write_bytes_per_sec: 0,
            in_flight_io: inflight1,
            sample_duration_ms: elapsed_ms,
            pending_dirty_bytes: read_pending_dirty_bytes(),
        });
    };

    let delta_bytes = sectors2.saturating_sub(sectors1).saturating_mul(SECTOR_BYTES);
    let write_bps = delta_bytes.saturating_mul(1000) / elapsed_ms;
    // /sys/block/<dev>/stat 的 in_flight 包含读请求与瞬时 syncfs 抖动：
    // 仅当有实际写入字节，或整个采样窗口首尾均持续存在未完成队列时才上报在途 I/O
    let in_flight_io = if write_bps > 0 || (inflight1 > 0 && inflight2 > 0) {
        inflight2
    } else {
        0
    };
    let pending_dirty_bytes = if write_bps > 0 || in_flight_io > 0 {
        read_pending_dirty_bytes()
    } else {
        0
    };

    Ok(IoProbeSample {
        write_bytes_per_sec: write_bps,
        in_flight_io,
        sample_duration_ms: elapsed_ms,
        pending_dirty_bytes,
    })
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
