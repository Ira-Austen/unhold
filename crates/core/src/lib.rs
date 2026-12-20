pub mod linux_parsers;
pub mod model;
#[cfg(any(target_os = "linux", test))]
mod mount_cycle;
pub mod office;
pub mod risk;
pub mod traits;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use model::{
    AccessMode, DeleteOutcome, EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction,
    RemovableDevice, RiskLevel, ScanResult, ScannerDiagnostics, UnholdError,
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
    /// 是否尝试关闭当前用户的空闲占用及目标文件管理器窗口
    pub release_safe: bool,
    /// 允许强制结束静止的 Caution 进程（仍严格遵守活跃写入拦截）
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

/// 并行采样与扫描。诊断时保留采样失败的原因及进程证据，操作前再强制校验。
pub fn scan_with_activity<E: LockScanner + IoActivityProbe>(
    engine: &E,
    target: &LockTarget,
    ms: u64,
) -> Result<ScanResult, UnholdError> {
    let LockTarget::Device(device) = target else {
        return engine.scan(target);
    };
    let start = std::time::Instant::now();
    let (scan, probe) = thread::scope(|scope| {
        let task =
            thread::Builder::new().spawn_scoped(scope, || engine.probe_device_write(device, ms));
        let scan = engine.scan(target);
        let probe = match task {
            Ok(task) => task
                .join()
                .unwrap_or_else(|_| Err(UnholdError::System("采样线程异常退出".into()))),
            Err(err) => Err(UnholdError::System(format!("无法启动采样线程，{err}"))),
        };
        (scan, probe)
    });
    let mut scan = scan?;
    scan.scan_duration_ms = start.elapsed().as_millis() as u64;
    Ok(merge_activity(scan, probe))
}

fn merge_activity(mut scan: ScanResult, probe: Result<IoProbeSample, UnholdError>) -> ScanResult {
    match probe {
        Ok(sample) => {
            let possible_write = scan
                .entries
                .iter()
                .any(|e| matches!(e.access_mode, AccessMode::Write | AccessMode::Unknown))
                || scan.entries.is_empty()
                || scan.inaccessible_process_count > 0;
            scan.device_write_bps = sample.write_bytes_per_sec;
            scan.in_flight_io = if possible_write || sample.write_bytes_per_sec > 0 {
                sample.in_flight_io
            } else {
                0
            };
            if scan.probe_error.is_none() && scan.device_write_bps == 0 && scan.in_flight_io == 0 {
                // 进程计数器还包含系统盘写入，只有明确的空闲样本可以消除噪声。
                for e in &mut scan.entries {
                    e.write_bytes_per_sec = 0;
                }
            }
        }
        Err(err) => {
            scan.probe_error = Some(match scan.probe_error {
                Some(reason) => format!("{reason}。{err}"),
                None => err.to_string(),
            });
        }
    }
    for e in &mut scan.entries {
        e.risk = risk::assess_entry_risk(
            e.access_mode,
            e.write_bytes_per_sec,
            scan.device_write_bps,
            scan.in_flight_io,
            e.is_system_critical,
        );
        if scan.probe_error.is_some() {
            e.risk = e.risk.max(RiskLevel::Caution);
        }
    }
    scan
}

pub fn require_idle(scan: ScanResult) -> Result<ScanResult, UnholdError> {
    if scan.has_active_write() {
        return Err(UnholdError::ActiveWriteBlocked {
            write_bps: scan.device_write_bps,
            in_flight_io: scan.in_flight_io,
            scan: Some(Box::new(scan)),
        });
    }
    if let Some(reason) = &scan.probe_error {
        return Err(UnholdError::Busy {
            message: format!("写入状态未知，操作已停止。{reason}"),
            scan: Some(Box::new(scan)),
        });
    }
    Ok(scan)
}

pub fn confirm_device<E: DeviceProvider>(
    engine: &E,
    expected: &RemovableDevice,
) -> Result<(), UnholdError> {
    if engine
        .list_removable_devices()?
        .iter()
        .any(|d| expected.same_medium(d))
    {
        Ok(())
    } else {
        Err(UnholdError::NotFound(format!(
            "{} 已离线或介质发生变化，请刷新",
            expected.id
        )))
    }
}

// Windows 列表按卷展示，弹出却作用于整块物理盘。多卷共享采样窗口，逐卷保留占用证据。
fn confirm_eject_group<E: DeviceProvider + LockScanner + IoActivityProbe>(
    engine: &E,
    device: &RemovableDevice,
    probe_ms: u64,
) -> Result<Option<ScanResult>, UnholdError> {
    let group = || -> Result<Vec<RemovableDevice>, UnholdError> {
        Ok(engine
            .list_removable_devices()?
            .into_iter()
            .filter(|d| d.operation_key() == device.operation_key())
            .collect())
    };
    let volumes = group()?;
    if !volumes.iter().any(|d| device.same_medium(d)) {
        return Err(UnholdError::NotFound(format!(
            "{} 已离线或介质发生变化，请刷新",
            device.id
        )));
    }
    if volumes.len() == 1 {
        return Ok(None);
    }
    let samples = engine.probe_devices_write(&volumes, probe_ms);
    if samples.len() != volumes.len() {
        return Err(UnholdError::System("分区采样结果不完整，已停止弹出".into()));
    }
    let mut sibling_busy = None;
    for (volume, sample) in volumes.iter().zip(samples) {
        let scan = engine.scan(&LockTarget::Device(volume.clone()))?;
        let scan = require_idle(merge_activity(scan, sample))?;
        if !volume.same_medium(device) && !scan.entries.is_empty() && sibling_busy.is_none() {
            sibling_busy = Some(scan);
        }
    }
    let current = group()?;
    if current.len() != volumes.len()
        || volumes
            .iter()
            .any(|v| !current.iter().any(|d| v.same_medium(d)))
    {
        return Err(UnholdError::NotFound(
            "同一磁盘的分区已变化，请刷新后重试".into(),
        ));
    }
    Ok(sibling_busy)
}

fn checked_eject<E: VolumeEjector>(
    engine: &E,
    device: &RemovableDevice,
) -> Result<EjectOutcome, UnholdError> {
    let outcome = engine.flush_and_eject(device)?;
    if outcome.device_id != device.id
        || !outcome.flushed
        || !outcome.unmounted
        || (device.can_power_off && !outcome.powered_off)
        || (device.can_eject_media && !outcome.media_ejected)
    {
        return Err(UnholdError::System(format!(
            "设备操作未全部完成，请勿拔出。{}",
            outcome.message
        )));
    }
    Ok(outcome)
}

fn order_entries_for_release(entries: &[LockEntry]) -> Vec<LockEntry> {
    use std::collections::{HashMap, HashSet};

    let by_pid: HashMap<u32, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.pid, i))
        .collect();
    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut roots = Vec::new();
    for (idx, e) in entries.iter().enumerate() {
        if let Some(ppid) = e.ppid
            && ppid != e.pid
            && by_pid.contains_key(&ppid)
        {
            children.entry(ppid).or_default().push(idx);
        } else {
            roots.push(idx);
        }
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut visited = HashSet::with_capacity(entries.len());
    fn dfs(
        idx: usize,
        entries: &[LockEntry],
        children: &HashMap<u32, Vec<usize>>,
        visited: &mut HashSet<usize>,
        out: &mut Vec<LockEntry>,
    ) {
        if !visited.insert(idx) {
            return;
        }
        out.push(entries[idx].clone());
        if let Some(kids) = children.get(&entries[idx].pid) {
            for &kid in kids {
                dfs(kid, entries, children, visited, out);
            }
        }
    }
    for root in roots {
        dfs(root, entries, &children, &mut visited, &mut out);
    }
    for idx in 0..entries.len() {
        if !visited.contains(&idx) {
            dfs(idx, entries, &children, &mut visited, &mut out);
        }
    }
    out
}

fn busy_with_scan(mut message: String, scan: ScanResult) -> UnholdError {
    if !scan.entries.is_empty() {
        message.push_str(&format!(
            "，有 {} 个进程占用设备，请确认后处理",
            scan.entries.len()
        ));
    } else if scan.inaccessible_process_count > 0 {
        message.push_str(&format!(
            "，{} 个进程无法访问，可能还有未发现的占用",
            scan.inaccessible_process_count
        ));
    }
    UnholdError::Busy {
        message,
        scan: Some(Box::new(scan)),
    }
}

// 退出整个程序可能打断它向另一块外置盘复制文件，只有能排除跨盘占用时才自动请求退出。
fn can_close_for_eject<E: DeviceProvider + LockScanner>(
    engine: &E,
    device: &RemovableDevice,
    pid: u32,
) -> Result<bool, UnholdError> {
    let devices = engine.list_removable_devices()?;
    if !devices.iter().any(|d| d.same_medium(device)) {
        return Err(UnholdError::NotFound("设备已移除或更换".into()));
    }
    let paths: Vec<_> = devices
        .into_iter()
        .filter(|d| d.operation_key() != device.operation_key())
        .flat_map(|d| d.mount_points)
        .collect();
    if paths.is_empty() {
        return Ok(true);
    }
    let Ok(scan) = engine.scan(&LockTarget::Multiple(paths)) else {
        return Ok(false);
    };
    Ok(scan.probe_error.is_none()
        && !scan.inaccessible_pids.contains(&pid)
        && !scan.entries.iter().any(|other| other.pid == pid))
}

/// 多卷设备先检查整盘写入。遇到占用时按目标卷释放并复查。
pub fn safe_eject_device<E>(
    engine: &E,
    device: &RemovableDevice,
    opts: SafeEjectOptions,
) -> Result<EjectOutcome, UnholdError>
where
    E: LockScanner + IoActivityProbe + ProcessReleaser + VolumeEjector + DeviceProvider,
{
    let probe_ms = opts.probe_duration_ms();
    confirm_eject_group(engine, device, probe_ms)?;
    let busy_reason = match checked_eject(engine, device) {
        Ok(outcome) => return Ok(outcome),
        Err(UnholdError::Busy { message, .. }) => message,
        Err(other) => return Err(other),
    };

    let target = LockTarget::Device(device.clone());

    let mut scan = require_idle(scan_with_activity(engine, &target, probe_ms)?)?;
    let sibling = confirm_eject_group(engine, device, probe_ms)?;
    // 另一分区的占用只用于跟踪和诊断，不能按当前卷的路径关闭它的程序。
    if scan.entries.is_empty()
        && let Some(sibling) = sibling
    {
        return Err(busy_with_scan(busy_reason, sibling));
    }

    // 编辑中的文档需要用户在应用内处理，直接返回占用路径，避免无效的再次卸载。
    if (!opts.release_safe && !opts.force)
        || (!scan.entries.is_empty() && scan.entries.iter().all(|e| office::app_name(e).is_some()))
    {
        return Err(busy_with_scan(busy_reason, scan));
    }

    let initial_holders: std::collections::HashSet<_> =
        scan.entries.iter().map(|e| (e.pid, e.started_at)).collect();
    let mut tried: Vec<LockEntry> = Vec::new();

    // 最多两轮按父进程优先顺序温和释放：
    // 1) 父进程先退出，避免父进程重新拉起子进程；
    // 2) 第一轮后若出现新占用者（非已尝试且未退出/自动重启的同一程序），再自动补清一轮。
    for pass in 0..2 {
        if pass > 0 {
            // 两轮之间重新扫描过，首个新占用者也必须属于原介质且同盘各卷空闲。
            confirm_eject_group(engine, device, probe_ms)?;
        }
        let ordered = order_entries_for_release(&scan.entries);
        let mut released_in_pass = false;

        for original in ordered {
            let Some(action) = risk::recommended_action(&original) else {
                continue;
            };
            if tried.iter().any(|old| {
                (old.pid == original.pid && old.started_at == original.started_at)
                    || (pass > 0 && old.same_program(&original))
            }) {
                continue;
            }
            // 前一个进程退出可能需要等待保存，下一次释放前重新确认占用与写入。
            let fresh;
            let entry = if released_in_pass {
                fresh = require_idle(scan_with_activity(engine, &target, probe_ms)?)?;
                confirm_eject_group(engine, device, probe_ms)?;
                let Some(current) = fresh
                    .entries
                    .iter()
                    .find(|e| e.same_process_holder(&original))
                else {
                    continue;
                };
                current
            } else {
                &original
            };
            if action == ReleaseAction::GracefulClose
                && !can_close_for_eject(engine, device, entry.pid)?
            {
                continue;
            }
            released_in_pass = true;
            if release_for_target(engine, &target, entry, action).is_err()
                && opts.force
                && entry.risk == RiskLevel::Caution
                && !entry.is_system_critical
                && !risk::is_explorer_process(&entry.name)
            {
                release_checked(engine, &target, entry, ReleaseAction::ForceTerminate)?;
            }
            tried.push(original);
        }

        if !released_in_pass {
            if pass == 0 {
                scan = require_idle(scan_with_activity(engine, &target, 200)?)?;
            }
            break;
        }

        scan = require_idle(scan_with_activity(engine, &target, 200)?)?;
        if scan.entries.is_empty() {
            break;
        }
    }

    // 同一程序可能短暂重新打开设备。只等它自行释放，不向新实例重复发送退出请求。
    let replacement = |entry: &LockEntry| {
        !initial_holders.contains(&(entry.pid, entry.started_at))
            && !initial_holders.contains(&(entry.pid, None))
            && !tried
                .iter()
                .any(|old| old.pid == entry.pid && old.started_at == entry.started_at)
            && tried.iter().any(|old| {
                entry
                    .started_at
                    .zip(old.started_at)
                    .is_some_and(|(new, previous)| new > previous)
                    && entry.same_program(old)
            })
    };
    let attempted = !tried.is_empty();
    // 即使没有可见占用，桌面服务和内核也可能暂时保留挂载引用。
    let retry_delays_ms: &[u64] = if attempted {
        &[0, 200, 350, 500]
    } else if device.identity.is_some() && scan.entries.is_empty() {
        &[0, 200, 350]
    } else {
        &[0]
    };

    let mut last_busy: Option<String> = None;
    for &delay_ms in retry_delays_ms {
        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
            scan = require_idle(scan_with_activity(engine, &target, 150)?)?;
        }
        let sibling = confirm_eject_group(engine, device, probe_ms)?;
        if !scan.entries.is_empty() {
            if scan.entries.iter().all(replacement) {
                continue;
            }
            if delay_ms > 0 {
                break;
            }
        }
        match checked_eject(engine, device) {
            Ok(outcome) => return Ok(outcome),
            Err(UnholdError::Busy { message, .. }) => {
                if scan.entries.is_empty()
                    && let Some(sibling) = sibling
                {
                    return Err(busy_with_scan(message, sibling));
                }
                last_busy = Some(message);
            }
            Err(other) => return Err(other),
        }
    }

    let mut message = last_busy.unwrap_or(busy_reason);
    if attempted && scan.entries.is_empty() {
        scan = require_idle(scan_with_activity(engine, &target, 150)?)?;
        confirm_device(engine, device)?;
    }
    if let Some(entry) = scan.entries.iter().find(|e| replacement(e)) {
        message = format!(
            "「{}」的新实例（PID {}）仍在占用设备，{message}",
            entry.name, entry.pid
        );
    }
    Err(busy_with_scan(message, scan))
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
        if let Some(ref norm) = normalized_drive
            && dev.id.eq_ignore_ascii_case(norm)
        {
            return Ok(dev);
        }
        if let Some(ref blk) = dev.block_device
            && (blk == trimmed
                || blk.trim_start_matches("/dev/") == trimmed.trim_start_matches("/dev/"))
        {
            return Ok(dev);
        }
        for mp in &dev.mount_points {
            let mp_str = mp.to_string_lossy();
            let mp_clean = mp_str.trim_end_matches(['\\', '/']);
            let q_clean = trimmed.trim_end_matches(['\\', '/']);
            if mp_clean == q_clean || (cfg!(windows) && mp_clean.eq_ignore_ascii_case(q_clean)) {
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
    if matches!(bytes, [_, b':'] | [_, b':', b'/' | b'\\']) && bytes[0].is_ascii_alphabetic() {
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
    let scan = require_idle(engine.scan(&target)?)?;
    let mut released_pids = Vec::new();
    if !scan.entries.is_empty() {
        let mut failed = false;
        for entry in &scan.entries {
            let Some(action) = risk::recommended_action(entry) else {
                continue;
            };
            if !release_safe
                || (entry.risk != RiskLevel::Safe && action != ReleaseAction::CloseExplorerWindow)
            {
                continue;
            }
            let fresh;
            let entry = if !released_pids.is_empty() {
                fresh = require_idle(engine.scan(&target)?)?;
                let Some(current) = fresh.entries.iter().find(|e| e.same_process_holder(entry))
                else {
                    continue;
                };
                current
            } else {
                entry
            };
            if release_for_target(engine, &target, entry, action).is_ok() {
                released_pids.push(entry.pid);
            } else {
                failed = true;
                break;
            }
        }
        if !released_pids.is_empty() {
            thread::sleep(Duration::from_millis(250));
        }
        let latest = require_idle(engine.scan(&target)?)?;
        if failed || !latest.entries.is_empty() {
            return Err(UnholdError::Busy {
                message: format!(
                    "释放失败或仍有 {} 个进程占用，文件已保留",
                    latest.entries.len()
                ),
                scan: Some(Box::new(latest)),
            });
        }
    }

    let delete_res = if use_trash {
        trash::delete(path).map_err(|e| UnholdError::System(format!("移入回收站失败: {e}")))
    } else if matches!(target, LockTarget::Directory(_)) {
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

/// 使用最新扫描记录执行，禁止把外部传入的 PID、进程名或句柄直接交给平台层。
pub fn release_checked<E: LockScanner + IoActivityProbe + ProcessReleaser + DeviceProvider>(
    engine: &E,
    target: &LockTarget,
    expected: &LockEntry,
    action: ReleaseAction,
) -> Result<(), UnholdError> {
    let fresh = require_idle(scan_with_activity(engine, target, 250)?)?;
    if let LockTarget::Device(d) = target {
        confirm_device(engine, d)?;
    }
    let mut entry = fresh
        .entries
        .into_iter()
        .find(|e| e.same_process_holder(expected))
        .ok_or_else(|| {
            UnholdError::NotFound("原进程或占用已变化，无法确认身份，请重新扫描".into())
        })?;
    if entry.access_mode == AccessMode::Unknown
        || (entry.is_system_critical && action != ReleaseAction::CloseExplorerWindow)
    {
        return Err(UnholdError::PermissionDenied(
            "访问权限未知或属于系统关键进程".into(),
        ));
    }
    if action == ReleaseAction::GracefulClose
        && office::app_name(&entry).is_some()
        && (!entry.is_current_user
            || entry.locked_paths_truncated
            || expected.locked_paths_truncated
            || !entry.same_locked_paths(expected)
            || !entry
                .locked_paths
                .iter()
                .any(|p| office::document_name(p).is_some()))
    {
        return Err(UnholdError::PermissionDenied(
            "无法确认当前用户的文档占用，请切换到编辑器手动处理".into(),
        ));
    }
    if action == ReleaseAction::CloseHandleOnly {
        if entry.access_mode != AccessMode::ReadOnly
            || !entry.same_locked_paths(expected)
            || expected.raw_handles.is_empty()
            || !expected
                .raw_handles
                .iter()
                .all(|h| entry.raw_handles.contains(h))
        {
            return Err(UnholdError::PermissionDenied(
                "只读句柄已变化或无法确认".into(),
            ));
        }
        entry.raw_handles.clone_from(&expected.raw_handles);
        entry.raw_handles.sort_unstable();
        entry.raw_handles.dedup();
    }
    release_for_target(engine, target, &entry, action)
}

fn release_for_target<E: ProcessReleaser>(
    engine: &E,
    target: &LockTarget,
    entry: &LockEntry,
    action: ReleaseAction,
) -> Result<(), UnholdError> {
    if action != ReleaseAction::CloseExplorerWindow {
        return engine.release(entry, action);
    }
    if !risk::is_explorer_process(&entry.name) {
        return Err(UnholdError::Unsupported("目标不是文件管理器".into()));
    }
    let mut window = entry.clone();
    let mut paths = target.root_paths();
    for p in &entry.locked_paths {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    window.locked_paths = paths;
    engine.release(&window, action)
}

pub fn release_pid<E: ProcessReleaser + LockScanner + IoActivityProbe + DeviceProvider>(
    engine: &E,
    pid: u32,
    name: Option<String>,
    action: ReleaseAction,
    raw_handles: Vec<u64>,
    target_paths: Vec<std::path::PathBuf>,
) -> Result<(), UnholdError> {
    let [path] = target_paths.as_slice() else {
        return Err(UnholdError::NotFound(
            "释放前必须指定一个 --path 目标".into(),
        ));
    };
    let target = resolve_target(engine, &path.to_string_lossy())?;
    let first = require_idle(scan_with_activity(engine, &target, 250)?)?;
    let mut expected = first
        .entries
        .into_iter()
        .find(|e| e.pid == pid && name.as_ref().is_none_or(|n| e.name.eq_ignore_ascii_case(n)))
        .ok_or_else(|| UnholdError::NotFound("该进程未占用指定目标或名称不匹配".into()))?;
    if action == ReleaseAction::CloseHandleOnly {
        if !raw_handles.iter().all(|h| expected.raw_handles.contains(h)) {
            return Err(UnholdError::NotFound("句柄不属于指定目标".into()));
        }
        expected.raw_handles = raw_handles;
    }
    release_checked(engine, &target, &expected, action)
}

pub fn resolve_target<E: DeviceProvider>(
    engine: &E,
    query: &str,
) -> Result<LockTarget, UnholdError> {
    match resolve_device(engine, query) {
        Ok(dev) => Ok(LockTarget::Device(dev)),
        Err(_) if Path::new(query).exists() => Ok(LockTarget::from_path(query)),
        Err(err) => Err(err),
    }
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

/// 获取核心扫描器的运行期内存诊断快照（默认不落盘）
pub fn scanner_diagnostics() -> ScannerDiagnostics {
    #[cfg(windows)]
    {
        windows::scanner::diagnostics()
    }
    #[cfg(not(windows))]
    {
        ScannerDiagnostics::default()
    }
}

/// 格式化扫描目标、占用数量和写入状态。
pub fn format_scan_summary(scan: &ScanResult) -> String {
    format!(
        "目标: {} | 占用进程: {} | 写速率: {} | 在途 I/O: {} | 耗时: {} ms",
        scan.target,
        scan.entries.len(),
        scan.rate_label(),
        scan.in_flight_io,
        scan.scan_duration_ms
    )
}
