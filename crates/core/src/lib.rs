pub mod linux_parsers;
pub mod model;
pub mod risk;
pub mod traits;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use model::{
    DeleteOutcome, EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction,
    RemovableDevice, RiskLevel, ScanResult, UnholdError,
};
use std::path::Path;
use std::thread;
use std::time::Duration;
use traits::{DeviceProvider, IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector};

#[cfg(windows)]
pub type PlatformEngine = windows::WindowsEngine;

#[cfg(target_os = "linux")]
pub type PlatformEngine = linux::LinuxEngine;

/// 安全弹出选项
#[derive(Debug, Clone, Copy, Default)]
pub struct SafeEjectOptions {
    /// 是否自动温和释放绿色低风险占用（及文件管理器窗口）
    pub release_safe: bool,
    /// 允许强制结束静止的 Caution 进程（仍严格遵守活跃写入拦截，除非 ignore_active_write 为 true）
    pub force: bool,
    /// 写流量采样毫秒数（默认 500ms）
    pub probe_ms: u64,
}

impl SafeEjectOptions {
    pub fn probe_duration_ms(&self) -> u64 {
        if self.probe_ms == 0 {
            500
        } else {
            self.probe_ms
        }
    }
}

/// 严格遵循开发文档 2.2 时序图的安全弹出闭环：
/// 1. 快速尝试：Flush + 直接卸载/锁卷
/// 2. 若 Busy：并发写流量探测(500ms) + 占用扫描
/// 3. 若检测到活跃写入（红色高危）：立即拦截并返回 ActiveWriteBlocked
/// 4. 若允许自动释放：温和释放安全/资源管理器占用 -> 二次校验 -> Flush & Eject
pub fn safe_eject_device<E>(
    engine: &E,
    device: &RemovableDevice,
    opts: SafeEjectOptions,
) -> Result<EjectOutcome, UnholdError>
where
    E: LockScanner + IoActivityProbe + ProcessReleaser + VolumeEjector,
{
    // Step 1: 快速尝试刷盘并直接卸载
    match engine.flush_and_eject(device) {
        Ok(outcome) => return Ok(outcome),
        Err(UnholdError::Busy { .. }) => {}
        Err(other) => return Err(other),
    }

    // Step 2: 遇 Busy -> 采样 500ms 写流量 + 扫描目标卷占用进程
    let probe_ms = opts.probe_duration_ms();
    let target = LockTarget::Device(device.clone());

    let (probe_res, scan_res) = thread::scope(|s| {
        let probe_handle = s.spawn(|| engine.probe_device_write(device, probe_ms));
        let scan_handle = s.spawn(|| engine.scan(&target));
        (
            probe_handle
                .join()
                .unwrap_or_else(|_| Ok(IoProbeSample::default())),
            scan_handle
                .join()
                .unwrap_or_else(|_| Err(UnholdError::System("扫描线程异常退出".into()))),
        )
    });

    let probe = probe_res.unwrap_or_default();
    let mut scan = scan_res?;

    // 以真实块设备/卷探测结果为准，杜绝进程写系统盘或纯读在途 I/O 触发“0 B/s 写入高危拦截”误报
    let has_write_handle = scan
        .entries
        .iter()
        .any(|e| e.access_mode == model::AccessMode::Write);
    let unknown_high_priv = scan.entries.is_empty() && scan.inaccessible_process_count > 0;

    scan.device_write_bps = probe.write_bytes_per_sec;
    scan.in_flight_io = if probe.write_bytes_per_sec > 0
        || (probe.in_flight_io > 0 && (has_write_handle || unknown_high_priv))
    {
        probe.in_flight_io
    } else {
        0
    };

    // 若真实外置设备在整个探测窗口内写速率为 0 且无写相关在途 I/O，
    // 清除进程级全盘 /proc/<pid>/io 写速率，避免把进程写本地系统盘误判成写 U 盘
    if scan.device_write_bps == 0 && scan.in_flight_io == 0 {
        for entry in &mut scan.entries {
            entry.write_bytes_per_sec = 0;
        }
    }

    // 结合最新写流量重算每个条目的风险级别
    for entry in &mut scan.entries {
        entry.risk = risk::assess_entry_risk(
            entry.access_mode,
            entry.write_bytes_per_sec,
            scan.device_write_bps,
            scan.in_flight_io,
            entry.is_system_critical,
        );
    }

    // Step 3: 红色高危拦截 — 严禁跳过写入风控直接强杀
    if scan.has_active_write() {
        return Err(UnholdError::ActiveWriteBlocked {
            write_bps: scan.device_write_bps,
            in_flight_io: scan.in_flight_io,
            scan: Some(Box::new(scan)),
        });
    }

    if !opts.release_safe && !opts.force {
        let msg = if scan.entries.is_empty() && scan.inaccessible_process_count > 0 {
            format!(
                "当前登录用户下无占用程序，但跳过了 {} 个高权限进程，可能是系统服务或安全软件正在访问设备",
                scan.inaccessible_process_count
            )
        } else {
            format!("发现 {} 个占用进程，请确认后释放", scan.entries.len())
        };
        return Err(UnholdError::Busy {
            message: msg,
            scan: Some(Box::new(scan)),
        });
    }

    // Step 4: 按分级温和释放策略自动解除占用（绝不触碰活跃写入或系统关键进程）
    for entry in &scan.entries {
        if risk::is_explorer_process(&entry.name) {
            let _ = engine.release(entry, ReleaseAction::CloseExplorerWindow);
            continue;
        }
        if entry.is_system_critical {
            continue;
        }
        if entry.risk == RiskLevel::Safe {
            let graceful = engine.release(entry, ReleaseAction::GracefulClose);
            if graceful.is_err() && !entry.raw_handles.is_empty() {
                let _ = engine.release(entry, ReleaseAction::CloseHandleOnly);
            }
        } else if entry.risk == RiskLevel::Caution {
            // 静止的读写占用（当前 0 B/s 写入）：仅发送温和关闭信号（Windows 发 WM_CLOSE 允许保存，Linux 发 SIGTERM）
            let graceful = engine.release(entry, ReleaseAction::GracefulClose);
            if graceful.is_err() && opts.force {
                let _ = engine.release(entry, ReleaseAction::ForceTerminate);
            }
        }
    }

    // 短暂等待内核回收已关闭句柄，再进行二次写流量校验与刷盘弹出
    thread::sleep(Duration::from_millis(350));

    let recheck_probe = engine
        .probe_device_write(device, 250)
        .unwrap_or_default();
    if recheck_probe.write_bytes_per_sec > 0 {
        return Err(UnholdError::ActiveWriteBlocked {
            write_bps: recheck_probe.write_bytes_per_sec,
            in_flight_io: recheck_probe.in_flight_io,
            scan: Some(Box::new(scan)),
        });
    }

    // Step 5: 二次 Flush -> Lock/Unmount -> Eject/PowerOff
    match engine.flush_and_eject(device) {
        Ok(outcome) => Ok(outcome),
        Err(UnholdError::Busy { message, .. }) => {
            let updated_scan = engine.scan(&target).ok().map(Box::new);
            let final_scan = updated_scan.or_else(|| Some(Box::new(scan)));
            let friendly_msg = match final_scan.as_deref() {
                Some(s) if !s.entries.is_empty() => format!(
                    "已自动尝试释放，仍有 {} 个进程占用设备，请在下方手动处理后重试",
                    s.entries.len()
                ),
                Some(s) if s.inaccessible_process_count > 0 => format!(
                    "跳过了 {} 个高权限进程，可能存在系统服务占用，请尝试提权扫描",
                    s.inaccessible_process_count
                ),
                _ => message,
            };
            Err(UnholdError::Busy {
                message: friendly_msg,
                scan: final_scan,
            })
        }
        Err(other) => Err(other),
    }
}

/// 根据用户输入字符串（盘符如 "E:" / "E" / "E:\" 或路径 / 设备 ID）匹配外置设备
pub fn resolve_device<E: DeviceProvider>(
    engine: &E,
    query: &str,
) -> Result<RemovableDevice, UnholdError> {
    let devices = engine.list_removable_devices()?;
    let trimmed = query.trim();
    let normalized_drive = normalize_drive_query(trimmed);

    for dev in devices {
        if dev.id.eq_ignore_ascii_case(trimmed) {
            return Ok(dev);
        }
        if let Some(ref norm) = normalized_drive {
            if dev.id.eq_ignore_ascii_case(norm) {
                return Ok(dev);
            }
        }
        if let Some(ref blk) = dev.block_device {
            if blk.eq_ignore_ascii_case(trimmed)
                || blk.trim_start_matches("/dev/").eq_ignore_ascii_case(trimmed)
            {
                return Ok(dev);
            }
        }
        for mp in &dev.mount_points {
            let mp_str = mp.to_string_lossy();
            let mp_clean = mp_str.trim_end_matches(['\\', '/']);
            let q_clean = trimmed.trim_end_matches(['\\', '/']);
            if mp_clean.eq_ignore_ascii_case(q_clean) {
                return Ok(dev);
            }
        }
    }

    Err(UnholdError::NotFound(format!("未找到外置设备: {query}")))
}

fn normalize_drive_query(q: &str) -> Option<String> {
    let bytes = q.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }
    None
}

/// 安全解除占用并删除文件或目录（支持移入回收站）
pub fn safe_delete_path<E>(
    engine: &E,
    path: &Path,
    use_trash: bool,
    release_safe: bool,
) -> Result<DeleteOutcome, UnholdError>
where
    E: LockScanner + ProcessReleaser,
{
    if !path.exists() {
        return Err(UnholdError::NotFound(path.display().to_string()));
    }

    let target = LockTarget::from_path(path);
    let scan = engine.scan(&target)?;

    if scan.has_active_write() {
        return Err(UnholdError::ActiveWriteBlocked {
            write_bps: scan.device_write_bps,
            in_flight_io: scan.in_flight_io,
            scan: Some(Box::new(scan)),
        });
    }

    let mut released_pids = Vec::new();
    if !scan.entries.is_empty() {
        if !release_safe {
            return Err(UnholdError::Busy {
                message: format!("文件正被 {} 个进程占用", scan.entries.len()),
                scan: Some(Box::new(scan)),
            });
        }
        for entry in &scan.entries {
            if risk::is_explorer_process(&entry.name) {
                if engine
                    .release(entry, ReleaseAction::CloseExplorerWindow)
                    .is_ok()
                {
                    released_pids.push(entry.pid);
                }
            } else if !entry.is_system_critical && entry.risk == RiskLevel::Safe {
                if engine.release(entry, ReleaseAction::GracefulClose).is_ok() {
                    released_pids.push(entry.pid);
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }

    let delete_res = if use_trash {
        trash::delete(path).map_err(|e| UnholdError::System(format!("移入回收站失败: {e}")))
    } else if path.is_dir() {
        std::fs::remove_dir_all(path).map_err(|e| map_fs_delete_err(e, path))
    } else {
        std::fs::remove_file(path).map_err(|e| map_fs_delete_err(e, path))
    };

    delete_res.map(|()| DeleteOutcome {
        path: path.to_path_buf(),
        moved_to_trash: use_trash,
        released_pids,
    })
}

fn map_fs_delete_err(err: std::io::Error, path: &Path) -> UnholdError {
    match err.kind() {
        std::io::ErrorKind::NotFound => UnholdError::NotFound(path.display().to_string()),
        std::io::ErrorKind::PermissionDenied => {
            UnholdError::PermissionDenied(format!("无权删除 {}: {err}", path.display()))
        }
        _ => UnholdError::Busy {
            message: format!("无法删除 {}: {err}", path.display()),
            scan: None,
        },
    }
}

/// 便捷释放单个进程（CLI `release` 命令使用）
pub fn release_pid<E: ProcessReleaser>(
    engine: &E,
    pid: u32,
    name: Option<String>,
    action: ReleaseAction,
    raw_handles: Vec<u64>,
    target_paths: Vec<std::path::PathBuf>,
) -> Result<(), UnholdError> {
    let proc_name = name.unwrap_or_else(|| format!("pid-{pid}"));
    let entry = LockEntry {
        pid,
        ppid: None,
        is_system_critical: risk::is_system_critical_process(&proc_name, pid),
        name: proc_name,
        exe_path: None,
        user: None,
        is_current_user: true,
        access_mode: model::AccessMode::Unknown,
        risk: RiskLevel::Caution,
        write_bytes_per_sec: 0,
        locked_paths: target_paths,
        raw_handles,
    };
    engine.release(&entry, action)
}

/// 检查当前进程是否运行在 WoW64 下（Windows 32 位程序运行在 64 位系统）
pub fn is_wow64_environment() -> bool {
    #[cfg(windows)]
    {
        windows::is_running_under_wow64()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 扫描结果按进程树整理（便于上层 UI/CLI 调用）
pub fn format_scan_summary(scan: &ScanResult) -> String {
    format!(
        "目标: {} | 占用进程: {} | 写速率: {} | 在途 I/O: {} | 耗时: {} ms",
        scan.target,
        scan.entries.len(),
        model::format_rate(scan.device_write_bps),
        scan.in_flight_io,
        scan.scan_duration_ms
    )
}
