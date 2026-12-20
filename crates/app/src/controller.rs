use crate::settings::{AppSettings, ThemeMode};
use crate::system;
use crate::tray::{TrayCommand, TrayDevice, TrayHandle};
use crate::{AppWindow, DeviceItem, LockRow};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use unhold_core::model::{
    AccessMode, DeviceKind, EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction,
    RemovableDevice, RiskLevel, ScanResult, UnholdError, format_bytes, format_rate,
};
use unhold_core::office;
use unhold_core::risk::{build_process_tree, is_explorer_process};
use unhold_core::traits::{DeviceProvider, DiskRepairer, IoActivityProbe, VolumeEjector};
use unhold_core::{
    PlatformEngine, SafeEjectOptions, confirm_device, release_checked, safe_delete_path,
    safe_eject_device, scan_with_activity, scanner_diagnostics,
};

const REFRESH_WRITING: Duration = Duration::from_millis(1000);
const REFRESH_OCCUPIED: Duration = Duration::from_millis(1200);
const REFRESH_LOCKS_IDLE_SHORT: Duration = Duration::from_millis(1500);
const REFRESH_LOCKS_IDLE_LONG: Duration = Duration::from_millis(2000);
const REFRESH_IDLE_SHORT: Duration = Duration::from_millis(2500);
const REFRESH_IDLE_LONG: Duration = Duration::from_millis(4000);
const MAX_DIAGNOSTIC_EVENTS: usize = 32;
const RESPAWN_WINDOW: Duration = Duration::from_secs(60);
const EJECT_WAIT_LIMIT: Duration = Duration::from_secs(600);
const HOLDER_WAIT_LIMIT: Duration = Duration::from_secs(30);

fn compute_refresh_interval(
    is_writing_or_busy: bool,
    has_holders: bool,
    locks_visible: bool,
    consecutive_idle: &mut u32,
) -> Duration {
    if is_writing_or_busy {
        *consecutive_idle = 0;
        REFRESH_WRITING
    } else if has_holders {
        *consecutive_idle = 0;
        REFRESH_OCCUPIED
    } else {
        *consecutive_idle = consecutive_idle.saturating_add(1);
        if locks_visible {
            if *consecutive_idle <= 3 {
                REFRESH_LOCKS_IDLE_SHORT
            } else {
                REFRESH_LOCKS_IDLE_LONG
            }
        } else if *consecutive_idle <= 3 {
            REFRESH_IDLE_SHORT
        } else {
            REFRESH_IDLE_LONG
        }
    }
}

#[derive(Debug)]
struct MonitorState {
    window_visible: bool,
    auto_refresh: bool,
    active_tab: i32,
    device_locks_open: bool,
    user_collapsed_locks: bool,
    consecutive_idle_ticks: u32,
    next_interval: Duration,
    wake_immediate: bool,
}

impl Default for MonitorState {
    fn default() -> Self {
        Self {
            window_visible: false,
            auto_refresh: true,
            active_tab: 0,
            device_locks_open: false,
            user_collapsed_locks: false,
            consecutive_idle_ticks: 0,
            next_interval: REFRESH_OCCUPIED,
            wake_immediate: false,
        }
    }
}

struct DiagnosticsLog {
    started_at: Instant,
    total_scans: u64,
    failed_scans: u64,
    last_scan_duration_ms: u64,
    max_scan_duration_ms: u64,
    last_error: Option<String>,
    events: VecDeque<String>,
}

impl Default for DiagnosticsLog {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            total_scans: 0,
            failed_scans: 0,
            last_scan_duration_ms: 0,
            max_scan_duration_ms: 0,
            last_error: None,
            events: VecDeque::with_capacity(MAX_DIAGNOSTIC_EVENTS),
        }
    }
}

impl DiagnosticsLog {
    fn push_event(&mut self, message: impl Into<String>) {
        if self.events.len() >= MAX_DIAGNOSTIC_EVENTS {
            self.events.pop_front();
        }
        let elapsed = self.started_at.elapsed().as_secs();
        self.events
            .push_back(format!("[+{elapsed}s] {}", message.into()));
    }

    fn record_scan_ok(&mut self, duration_ms: u64, holders: usize, probe_error: Option<&str>) {
        self.total_scans = self.total_scans.saturating_add(1);
        self.last_scan_duration_ms = duration_ms;
        self.max_scan_duration_ms = self.max_scan_duration_ms.max(duration_ms);
        if let Some(reason) = probe_error {
            let clean = if reason.contains("超时") {
                "扫描超时"
            } else {
                "写入状态未知或扫描不完整"
            };
            self.last_error = Some(clean.into());
            self.push_event(format!(
                "扫描告警 ({duration_ms}ms, {holders} 占用): {clean}"
            ));
        }
    }

    fn record_scan_err(&mut self, err: &UnholdError) {
        self.total_scans = self.total_scans.saturating_add(1);
        self.failed_scans = self.failed_scans.saturating_add(1);
        let clean = diagnostic_error(err);
        self.last_error = Some(clean.into());
        self.push_event(format!("扫描失败: {clean}"));
    }
}

// 系统错误可能包含任意路径、卷标或文件名，导出的报告只记录类别和统计值。
fn diagnostic_error(err: &UnholdError) -> &'static str {
    match err {
        UnholdError::Busy { scan: Some(s), .. } if s.probe_error.is_some() => {
            "写入状态未知或扫描不完整"
        }
        UnholdError::Busy { .. } => "设备或目标被占用",
        UnholdError::ActiveWriteBlocked { .. } => "检测到写入或在途 I/O",
        UnholdError::PermissionDenied(_) => "权限不足",
        UnholdError::NotFound(_) => "目标不存在或介质已变化",
        UnholdError::Unsupported(_) => "不支持此操作",
        UnholdError::Helper { .. } => "提权助手失败",
        UnholdError::System(msg) if msg.contains("超时") => "操作超时",
        UnholdError::System(_) => "系统错误",
    }
}

fn format_elapsed_compact(dur: Duration) -> String {
    let secs = dur.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}m{:02}s", secs / 60, secs % 60)
    }
}

fn sync_model<T: PartialEq + Clone + 'static>(
    current: &ModelRc<T>,
    next: Vec<T>,
    assign: impl FnOnce(ModelRc<T>),
) {
    sync_model_by(current, next, |a, b| a == b, assign);
}

fn sync_model_by<T: Clone + 'static>(
    current: &ModelRc<T>,
    next: Vec<T>,
    eq: impl Fn(&T, &T) -> bool,
    assign: impl FnOnce(ModelRc<T>),
) {
    let len = current.row_count();
    if let Some(model) = current.as_any().downcast_ref::<VecModel<T>>() {
        // 增减占用进程时复用列表，避免整个滚动区域重建。
        for idx in (next.len()..len).rev() {
            model.remove(idx);
        }
        for (idx, item) in next.into_iter().enumerate() {
            if idx >= len {
                model.push(item);
            } else if !model.row_data(idx).as_ref().is_some_and(|c| eq(c, &item)) {
                model.set_row_data(idx, item);
            }
        }
        return;
    }
    if len == next.len()
        && next
            .iter()
            .enumerate()
            .all(|(i, item)| current.row_data(i).as_ref().is_some_and(|c| eq(c, item)))
    {
        return;
    }
    assign(ModelRc::from(Rc::new(VecModel::from(next))));
}

fn string_model_eq(a: &ModelRc<SharedString>, b: &ModelRc<SharedString>) -> bool {
    a.row_count() == b.row_count() && (0..a.row_count()).all(|i| a.row_data(i) == b.row_data(i))
}

fn lock_row_eq(a: &LockRow, b: &LockRow) -> bool {
    a.pid == b.pid
        && a.batch == b.batch
        && a.process_batch == b.process_batch
        && a.has_exe_path == b.has_exe_path
        && a.can_release == b.can_release
        && a.ppid_text == b.ppid_text
        && a.depth == b.depth
        && a.name == b.name
        && a.access_label == b.access_label
        && a.risk_level == b.risk_level
        && a.risk_label == b.risk_label
        && a.write_rate_text == b.write_rate_text
        && a.sample_path == b.sample_path
        && a.locked_path_count == b.locked_path_count
        && a.locked_paths_truncated == b.locked_paths_truncated
        && a.expanded == b.expanded
        && a.is_explorer == b.is_explorer
        && a.office_app == b.office_app
        && a.document_name == b.document_name
        && a.can_focus == b.can_focus
        && a.is_critical == b.is_critical
        && a.has_handles == b.has_handles
        && string_model_eq(&a.locked_paths, &b.locked_paths)
}

#[derive(Debug, Clone)]
struct EjectDiagnosis {
    device_key: String,
    title: String,
    reason: String,
    suggestion: String,
    report: String,
}

fn build_eject_diagnosis(dev: &RemovableDevice, err: &UnholdError) -> EjectDiagnosis {
    let (reason, suggestion, extra_scan) = match err {
        UnholdError::Busy { message, scan } => {
            if let Some(scan) = scan.as_deref() {
                if let Some(probe_err) = &scan.probe_error {
                    (
                        format!("原因：写入状态未知或扫描不完整（{probe_err}）"),
                        "建议：请检查设备连接后重新扫描，确认无写入再重试弹出。".to_string(),
                        Some(scan),
                    )
                } else if let Some(app) = office_holder(scan) {
                    (
                        format!("{app} 仍在使用此设备"),
                        "请保存并关闭此设备上的相关文档，确认占用解除后再重试弹出。".to_string(),
                        Some(scan),
                    )
                } else if !scan.entries.is_empty() {
                    (
                        format!("原因：仍有 {} 个程序占用设备", scan.entries.len()),
                        "若进程反复出现，请保存工作并关闭相关窗口或等待后台任务完成，再重新弹出。"
                            .to_string(),
                        Some(scan),
                    )
                } else if scan.inaccessible_process_count > 0 {
                    (
                        format!(
                            "原因：存在 {} 个无权访问的高权限/系统进程，可能仍在占用设备",
                            scan.inaccessible_process_count
                        ),
                        "建议：点击下方「提权深度扫描」或在设置页「立即提权重启」后重试。"
                            .to_string(),
                        Some(scan),
                    )
                } else {
                    (
                        format!("原因：系统拒绝弹出设备（{message}）"),
                        "建议：可能存在系统索引、安全软件或内核缓存尚未释放，请稍候重试。"
                            .to_string(),
                        Some(scan),
                    )
                }
            } else {
                (
                    format!("原因：设备正在被占用（{message}）"),
                    "建议：点击「查看占用」定位占用进程并关闭后重试。".to_string(),
                    None,
                )
            }
        }
        UnholdError::ActiveWriteBlocked {
            write_bps,
            in_flight_io,
            scan,
        } => (
            format!(
                "原因：检测到活跃写入（写速率 {}，在途 I/O {}）",
                format_rate(*write_bps),
                in_flight_io
            ),
            "请确认同一设备上的传输均已结束，再重试安全弹出。".to_string(),
            scan.as_deref(),
        ),
        UnholdError::PermissionDenied(msg) => (
            format!("原因：权限不足（{msg}）"),
            "建议：在设置页点击「立即提权重启」，以管理员权限重新执行弹出。".to_string(),
            None,
        ),
        UnholdError::NotFound(msg) => (
            format!("原因：设备已离线或介质发生变化（{msg}）"),
            "建议：请确认设备连接状态后点击右上角「刷新」。".to_string(),
            None,
        ),
        UnholdError::System(msg)
        | UnholdError::Unsupported(msg)
        | UnholdError::Helper { message: msg, .. } => {
            let suggestion = if msg.contains("超时") {
                "建议：存在阻塞句柄或慢速设备响应超时，请稍候重新扫描或重试弹出。"
            } else {
                "建议：请关闭可能访问该设备的程序后重试，必要时复制诊断信息排查。"
            };
            (format!("原因：{msg}"), suggestion.to_string(), None)
        }
    };

    let mut report_lines = vec![
        "安全弹出失败诊断".to_string(),
        format!("设备类型: {}", dev.kind.label_zh()),
        format!(
            "错误类别: {}（退出码 {}）",
            diagnostic_error(err),
            err.exit_code()
        ),
        suggestion.clone(),
    ];
    if let Some(scan) = extra_scan {
        report_lines.push(format!(
            "写入状态: {} (在途 I/O {}) | 占用进程: {} | 无权访问进程: {}",
            scan.rate_label(),
            scan.in_flight_io,
            scan.entries.len(),
            scan.inaccessible_process_count
        ));
        for e in scan.entries.iter().take(12) {
            report_lines.push(format!(
                "  - PID {} ({}, {})",
                e.pid,
                short_access_label(e.access_mode),
                short_risk_label(e.risk)
            ));
        }
    }

    EjectDiagnosis {
        device_key: device_key(dev),
        title: format!("安全弹出失败 · {}", dev.display_name),
        reason,
        suggestion,
        report: report_lines.join("\n"),
    }
}

fn sync_devices(ui: &AppWindow, items: Vec<DeviceItem>) {
    let key = ui.get_selected_device_id();
    let selected = items.iter().find(|d| d.id == key);
    ui.set_selected_device_busy(selected.is_some_and(|d| d.busy));
    ui.set_selected_device_waiting(selected.is_some_and(|d| d.cancellable));
    sync_model(&ui.get_devices(), items, |model| ui.set_devices(model));
}

fn device_key(device: &RemovableDevice) -> String {
    let fallback = device
        .identity
        .is_none()
        .then_some((&device.display_name, device.total_bytes));
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        device.id, device.block_device, device.identity, device.mount_points, device.kind, fallback
    )
}

#[derive(Debug, PartialEq, Eq)]
enum WaitStep {
    Writing,
    Flush,
    ConfirmIdle,
    Holders(u64),
    Office(&'static str),
    TimedOut,
    Ready,
}

fn office_holder(scan: &ScanResult) -> Option<&'static str> {
    scan.entries
        .iter()
        .filter(|e| e.access_mode != AccessMode::WorkingDir)
        .find_map(office::app_name)
}

struct EjectWait {
    needs_flush: bool,
    quiet_samples_needed: u8,
    holders_since: Option<Instant>,
}

impl EjectWait {
    fn new(writing: bool) -> Self {
        Self {
            needs_flush: writing,
            quiet_samples_needed: if writing { 2 } else { 0 },
            holders_since: None,
        }
    }

    fn observe(&mut self, scan: &ScanResult, allow_release: bool, now: Instant) -> WaitStep {
        if scan.has_active_write() {
            *self = Self::new(true);
            return WaitStep::Writing;
        }
        if self.needs_flush {
            self.needs_flush = false;
            return WaitStep::Flush;
        }
        if let Some(app) = office_holder(scan) {
            // 另存或替换文档时句柄可能短暂消失，连续两次未再检测到才继续。
            self.quiet_samples_needed = 2;
            self.holders_since = None;
            return WaitStep::Office(app);
        }
        self.quiet_samples_needed = self.quiet_samples_needed.saturating_sub(1);
        if self.quiet_samples_needed > 0 {
            return WaitStep::ConfirmIdle;
        }
        if !scan.entries.is_empty() && (!allow_release || has_possible_writer(scan)) {
            let since = *self.holders_since.get_or_insert(now);
            let elapsed = now.duration_since(since);
            if elapsed >= HOLDER_WAIT_LIMIT {
                return WaitStep::TimedOut;
            }
            return WaitStep::Holders(HOLDER_WAIT_LIMIT.as_secs() - elapsed.as_secs());
        }
        WaitStep::Ready
    }
}

struct BusyTask {
    label: String,
    cancel: Option<Arc<AtomicBool>>,
}

#[derive(Default)]
struct DeviceState {
    devices: Vec<RemovableDevice>,
    probes: HashMap<String, IoProbeSample>,
    busy: HashMap<String, BusyTask>,
}

impl DeviceState {
    fn allows_manual_release(&self, dev: &RemovableDevice) -> bool {
        self.busy
            .get(dev.operation_key())
            .is_none_or(|task| task.cancel.is_some())
    }

    // 诊断只带展示名称，须先核对原介质，再在同一物理盘内唯一定位分区。
    fn scanned_volume(&self, dev: &RemovableDevice, scan: &ScanResult) -> Option<&RemovableDevice> {
        if !self.devices.iter().any(|d| d.same_medium(dev)) {
            return None;
        }
        let mut matches = self
            .devices
            .iter()
            .filter(|d| d.operation_key() == dev.operation_key() && d.display_name == scan.target);
        let volume = matches.next()?;
        matches.next().is_none().then_some(volume)
    }

    fn wait_volume(&self, dev: &RemovableDevice, scan: &ScanResult) -> Option<RemovableDevice> {
        if dev.identity.is_none() || scan.probe_error.is_some() {
            return None;
        }
        self.scanned_volume(dev, scan)
            .filter(|volume| volume.identity.is_some())
            .cloned()
    }

    fn reserve_batch(&mut self) -> (Vec<RemovableDevice>, Vec<String>) {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        let mut skipped = Vec::new();
        for dev in self.devices.clone() {
            // 只预留一次物理弹出任务，核心层会复查同盘的其他卷。
            if !seen.insert(dev.operation_key().to_owned()) {
                continue;
            }
            if self.reserve(&dev, "批量弹出中...") {
                targets.push(dev);
            } else {
                skipped.push(format!("– {} — 已有任务运行", dev.display_name));
            }
        }
        (targets, skipped)
    }

    fn tray_items(&self) -> Vec<TrayDevice> {
        self.devices
            .iter()
            .map(|dev| {
                let (action, command) = match self.busy.get(dev.operation_key()) {
                    Some(task) if task.cancel.is_some() => {
                        ("取消等待", Some(TrayCommand::CancelEject(device_key(dev))))
                    }
                    Some(_) => ("处理中", None),
                    None => ("安全弹出", Some(TrayCommand::EjectDevice(device_key(dev)))),
                };
                TrayDevice {
                    label: format!("{action} · {}", dev.display_name),
                    command,
                }
            })
            .collect()
    }

    fn items(&self) -> Vec<DeviceItem> {
        self.devices
            .iter()
            .map(|d| {
                let busy = self.busy.get(d.operation_key());
                device_to_ui(
                    d,
                    self.probes.get(&device_key(d)).copied(),
                    busy.map(|b| (b.label.as_str(), b.cancel.is_some())),
                )
            })
            .collect()
    }

    fn reserve(&mut self, dev: &RemovableDevice, label: &str) -> bool {
        use std::collections::hash_map::Entry;
        let Entry::Vacant(slot) = self.busy.entry(dev.operation_key().to_owned()) else {
            return false;
        };
        slot.insert(BusyTask {
            label: label.into(),
            cancel: None,
        });
        true
    }

    fn enable_cancel(&mut self, dev: &RemovableDevice, label: &str) -> Arc<AtomicBool> {
        let entry = self
            .busy
            .entry(dev.operation_key().to_owned())
            .or_insert_with(|| BusyTask {
                label: label.into(),
                cancel: None,
            });
        entry.label = label.into();
        entry
            .cancel
            .get_or_insert_with(|| Arc::new(AtomicBool::new(false)))
            .clone()
    }

    fn update_busy_label(&mut self, dev: &RemovableDevice, label: String) {
        if let Some(task) = self.busy.get_mut(dev.operation_key())
            && task.cancel.is_some()
        {
            task.label = label;
        }
    }

    // 与取消请求共用设备锁，保证只可能有一方成功。
    fn begin_final_eject(&mut self, dev: &RemovableDevice) -> bool {
        let Some(task) = self.busy.get_mut(dev.operation_key()) else {
            return false;
        };
        if task.cancel.take().is_none() {
            return false;
        }
        task.label = "正在弹出...".into();
        true
    }

    fn cancel_task_by_key(&mut self, key: &str) -> Option<String> {
        let dev = self.devices.iter().find(|d| device_key(d) == key)?;
        let name = dev.display_name.clone();
        let task = self.busy.get_mut(dev.operation_key())?;
        let flag = task.cancel.take()?;
        flag.store(true, Ordering::Relaxed);
        task.label = "正在取消...".into();
        Some(name)
    }
}

#[derive(Clone)]
struct ScanRequest {
    batch: i32,
    target: LockTarget,
    elevated: bool,
}
impl ScanRequest {
    fn new(target: LockTarget, elevated: bool) -> Self {
        static NEXT: AtomicI32 = AtomicI32::new(1);
        Self {
            batch: NEXT.fetch_add(1, Ordering::Relaxed),
            target,
            elevated,
        }
    }
}

struct RecentRelease {
    entry: LockEntry,
    previous: HashSet<HolderKey>,
    at: Instant,
    notified: bool,
}

struct RestartCandidate {
    released: LockEntry,
    current: LockEntry,
    count: usize,
}

type HolderKey = (u32, Option<u64>);

struct ReleaseSnapshot {
    target: LockTarget,
    entry: LockEntry,
    previous_holders: Option<HashSet<HolderKey>>,
}

/// 排除原实例仍在、其他既有实例及无法判断启动顺序的记录。
fn detect_respawned_holder<'a>(
    entries: &'a [LockEntry],
    released: &LockEntry,
    previous: &HashSet<HolderKey>,
) -> Option<&'a LockEntry> {
    let started = released.started_at?;
    if entries
        .iter()
        .any(|e| e.pid == released.pid && e.started_at.is_none_or(|t| t == started))
    {
        return None;
    }
    entries.iter().find(|e| {
        e.started_at.is_some_and(|t| t > started)
            && !previous.contains(&(e.pid, e.started_at))
            && !previous.contains(&(e.pid, None))
            && e.same_program(released)
    })
}

fn format_respawn_guidance(
    old_entry: &LockEntry,
    new_entry: &LockEntry,
    sup: &system::ProcessSupervisorInfo,
    repeat_count: usize,
) -> String {
    let mut lines = vec![format!(
        "「{}」疑似自动重启（原 PID {} → 新 PID {}）。请先核对新实例和占用路径，避免重复结束进程。",
        old_entry.name, old_entry.pid, new_entry.pid
    )];
    if repeat_count >= 2 {
        lines.push(format!(
            "（近 1 分钟内已连续尝试处理该进程 {repeat_count} 次）"
        ));
    }
    lines.push(String::new());

    if let Some(unit) = sup.systemd_unit.as_deref() {
        let scope = if sup.is_user_service {
            "用户级"
        } else {
            "系统级"
        };
        lines.push(format!("• {scope} systemd 服务为 {unit}"));
        lines.push("• 请先关闭相关窗口或等待后台任务完成。手动停止整个服务可能影响其他进程，请先评估影响。".into());
    } else if let Some(ppid) = sup.parent_pid
        && !sup
            .parent_name
            .as_deref()
            .is_some_and(|n| matches!(n, "systemd" | "init"))
    {
        let parent_label = sup
            .parent_name
            .as_deref()
            .map(|n| format!("「{n}」(PID {ppid})"))
            .unwrap_or_else(|| format!("PID {ppid}"));
        lines.push(format!("• 上级父进程：{parent_label}"));
        lines.push(format!(
            "• 请核对父进程 {parent_label} 是否在自动启动子进程，保存工作后关闭相关窗口再重试。"
        ));
    } else {
        lines.push("• 桌面会话或后台服务可能重新启动此程序，也可能有其他实例正在访问目标。".into());
        lines.push(
            "• 建议操作：请先关闭所有访问该设备的窗口，或等待后台任务结束。若正在等待自动弹出，释放后会自动继续。".into(),
        );
    }

    lines.join("\n")
}

#[derive(Default)]
struct ScanSlot {
    request: Option<ScanRequest>,
    displayed: Option<i32>,
    entries: Vec<LockEntry>,
    /// 记录当前列表中每个进程实例 (pid, started_at) 最初出现时的有效 batch，
    /// 避免后台刷新因其他进程变化或路径增减误使确认弹窗失效，同时严格拦截 PID 复用。
    entry_batches: HashMap<HolderKey, i32>,
    can_release: bool,
    expanded_keys: HashSet<(u32, Option<u64>)>,
    pending: bool,
    /// 完整的深度记录仅保留至普通扫描可以核实该 PID 为止。
    deep_records: Vec<LockEntry>,
    inaccessible_pids: Vec<u32>,
    recent_releases: Vec<RecentRelease>,
    refresh_after_pending: bool,
    /// 单调递增版本号，防止乱序异步 UI 回调覆盖更新的列表或已清空的状态
    ui_seq: u64,
}
impl ScanSlot {
    fn multi_target(&self) -> Option<&LockTarget> {
        let target = &self.request.as_ref()?.target;
        matches!(target, LockTarget::Multiple(_)).then_some(target)
    }

    fn reset(&mut self) {
        let next_seq = self.ui_seq.wrapping_add(1);
        *self = Self {
            ui_seq: next_seq,
            ..Self::default()
        };
    }

    fn begin(&mut self, target: LockTarget) -> ScanRequest {
        self.begin_with_mode(target, false, false)
    }
    fn begin_elevated(&mut self, target: LockTarget) -> ScanRequest {
        self.begin_with_mode(target, true, true)
    }
    /// 同目标重扫时保留当前展示与可操作记录，避免刷新期间闪烁或点击失效；切换目标时正常重置。
    fn begin_refresh_keep_visible(&mut self, target: LockTarget) -> ScanRequest {
        self.begin_with_mode(target, false, true)
    }
    fn begin_with_mode(
        &mut self,
        target: LockTarget,
        elevated: bool,
        keep_if_same: bool,
    ) -> ScanRequest {
        let same_target = self.has_same_target(&target);
        let request = ScanRequest::new(target, elevated);
        self.request = Some(request.clone());
        if !(keep_if_same && same_target) {
            self.displayed = None;
            self.entries.clear();
            self.deep_records.clear();
            self.inaccessible_pids.clear();
            self.entry_batches.clear();
            self.can_release = false;
            self.ui_seq = self.ui_seq.wrapping_add(1);
        }
        if !same_target {
            self.expanded_keys.clear();
            self.recent_releases.clear();
        }
        self.pending = true;
        self.refresh_after_pending = false;
        request
    }
    fn current(&self, batch: i32) -> bool {
        self.request.as_ref().is_some_and(|r| r.batch == batch)
    }
    fn has_same_target(&self, target: &LockTarget) -> bool {
        self.request
            .as_ref()
            .is_some_and(|r| r.target.same_target(target))
    }
    fn refresh(&mut self) -> Option<ScanRequest> {
        self.refresh_target(self.request.as_ref()?.target.clone())
    }
    fn refresh_target(&mut self, target: LockTarget) -> Option<ScanRequest> {
        if self.pending || !self.has_same_target(&target) {
            return None;
        }
        Some(self.begin_refresh_keep_visible(target))
    }
    fn elevated_pending(&self) -> bool {
        self.pending && self.request.as_ref().is_some_and(|r| r.elevated)
    }
    fn begin_manual_scan(&mut self, target: LockTarget) -> Option<ScanRequest> {
        if self.elevated_pending() && self.has_same_target(&target) {
            return None;
        }
        Some(self.begin_refresh_keep_visible(target))
    }
    fn update_deep_records(&mut self, scan: &mut ScanResult) {
        if self.elevated_pending() {
            // 提权助手可见的其他用户及上次无权访问的进程，只提供路径和身份供查看。
            let (live, records) = std::mem::take(&mut scan.entries)
                .into_iter()
                .partition(|e| e.is_current_user && !self.inaccessible_pids.contains(&e.pid));
            scan.entries = live;
            if self.deep_records != records {
                self.displayed = None;
                self.deep_records = records;
            }
        } else {
            self.inaccessible_pids = std::mem::take(&mut scan.inaccessible_pids);
            let old_len = self.deep_records.len();
            self.deep_records.retain(|old| {
                self.inaccessible_pids.contains(&old.pid)
                    && !scan.entries.iter().any(|e| e.pid == old.pid)
            });
            if self.deep_records.len() != old_len {
                self.displayed = None;
            }
        }
    }

    fn after_release(
        &mut self,
        target: LockTarget,
        released: Option<(LockEntry, HashSet<HolderKey>)>,
    ) -> Option<ScanRequest> {
        if !self.has_same_target(&target) {
            return None;
        }
        if let Some((entry, previous)) = released {
            self.recent_releases
                .retain(|r| r.at.elapsed() <= RESPAWN_WINDOW);
            for r in &mut self.recent_releases {
                if r.entry.same_program(&entry) {
                    r.notified = true;
                }
            }
            self.recent_releases.push(RecentRelease {
                entry,
                previous,
                at: Instant::now(),
                notified: false,
            });
        }
        // 在途扫描可能早于进程退出，完成后合并补扫一次。
        self.refresh_after_pending = self.pending;
        self.refresh_target(target)
    }

    fn take_follow_up(&mut self) -> Option<ScanRequest> {
        if !self.refresh_after_pending {
            return None;
        }
        self.refresh()
    }

    fn restart_candidate(&mut self) -> Option<RestartCandidate> {
        self.recent_releases
            .retain(|r| r.at.elapsed() <= RESPAWN_WINDOW);
        self.recent_releases
            .iter()
            .filter(|r| !r.notified)
            .find_map(|r| {
                let current = detect_respawned_holder(&self.entries, &r.entry, &r.previous)?;
                Some(RestartCandidate {
                    released: r.entry.clone(),
                    current: current.clone(),
                    count: self
                        .recent_releases
                        .iter()
                        .filter(|other| other.entry.same_program(&r.entry))
                        .count(),
                })
            })
    }

    fn mark_notified(&mut self, candidate: &RestartCandidate) -> bool {
        let Some(release) = self.recent_releases.iter_mut().find(|r| {
            !r.notified && r.entry == candidate.released && r.at.elapsed() <= RESPAWN_WINDOW
        }) else {
            return false;
        };
        release.notified = true;
        true
    }
    fn finish(&mut self, batch: i32, entries: Vec<LockEntry>, ok: bool, can_release: bool) -> bool {
        if !self.current(batch) {
            return false;
        }
        if !ok && self.elevated_pending() {
            self.pending = false;
            return true;
        }
        let mut next_batches = HashMap::with_capacity(entries.len());
        for e in &entries {
            let key = (e.pid, e.started_at);
            let unchanged_identity = self.entries.iter().find(|old| {
                self.can_release
                    && can_release
                    && old.access_mode != AccessMode::Unknown
                    && e.same_process_holder(old)
            });
            let kept = unchanged_identity
                .and_then(|_| self.entry_batches.get(&key).copied())
                .unwrap_or(batch);
            next_batches.insert(key, kept);
        }
        if self.displayed.is_none() || self.entries != entries || self.can_release != can_release {
            self.displayed = Some(batch);
        }
        self.entries = entries;
        self.entry_batches = next_batches;
        self.can_release = can_release;
        self.expanded_keys.retain(|key| {
            self.entries
                .iter()
                .chain(&self.deep_records)
                .any(|e| (e.pid, e.started_at) == *key)
        });
        self.pending = false;
        self.ui_seq = self.ui_seq.wrapping_add(1);
        true
    }
    fn batch_valid_for(&self, batch: i32, entry: &LockEntry) -> bool {
        self.displayed == Some(batch)
            || self
                .entry_batches
                .get(&(entry.pid, entry.started_at))
                .is_some_and(|&b| b == batch)
    }
    fn toggle_expand(&mut self, batch: i32, pid: u32) -> Option<Vec<LockRow>> {
        let entry = self
            .entries
            .iter()
            .chain(&self.deep_records)
            .find(|e| e.pid == pid)?;
        if !self.batch_valid_for(batch, entry) {
            return None;
        }
        let key = (entry.pid, entry.started_at);
        if !self.expanded_keys.remove(&key) {
            self.expanded_keys.insert(key);
        }
        Some(self.lock_rows())
    }
    fn lock_rows(&self) -> Vec<LockRow> {
        let mut rows = scan_to_lock_rows(
            &self.entries,
            self.displayed.unwrap_or_default(),
            &self.entry_batches,
            self.can_release,
            &self.expanded_keys,
        );
        if !self.deep_records.is_empty() {
            let records = scan_to_lock_rows(
                &self.deep_records,
                self.displayed.unwrap_or_default(),
                &HashMap::new(),
                false,
                &self.expanded_keys,
            );
            rows.extend(records.into_iter().map(|mut row| {
                row.risk_level = 1;
                row.risk_label = "待复核".into();
                row.access_label = "深度记录".into();
                row.write_rate_text = SharedString::default();
                row
            }));
        }
        rows
    }
    fn lookup(&self, batch: i32, pid: u32) -> Option<(LockTarget, LockEntry)> {
        let request = self.request.as_ref()?;
        let entry = self
            .entries
            .iter()
            .chain(&self.deep_records)
            .find(|e| e.pid == pid)?;
        if !self.batch_valid_for(batch, entry) {
            return None;
        }
        Some((request.target.clone(), entry.clone()))
    }
    fn prepare_release(
        &self,
        batch: i32,
        pid: u32,
        action: ReleaseAction,
    ) -> Option<ReleaseSnapshot> {
        let (target, entry) = self.lookup(batch, pid)?;
        let exits_process = action == ReleaseAction::ForceTerminate
            || (action == ReleaseAction::GracefulClose && office::app_name(&entry).is_none());
        // 句柄和窗口必须来自屏幕上那一版列表，不能仅凭进程身份替换成最新路径或句柄。
        if !self.can_release || (!exits_process && self.displayed != Some(batch)) {
            return None;
        }
        if !self
            .entry_batches
            .contains_key(&(entry.pid, entry.started_at))
        {
            return None;
        }
        Some(ReleaseSnapshot {
            target,
            entry,
            previous_holders: exits_process.then(|| {
                self.entries
                    .iter()
                    .chain(&self.deep_records)
                    .map(|e| (e.pid, e.started_at))
                    .collect()
            }),
        })
    }
}

pub struct AppController {
    ui_weak: Weak<AppWindow>,
    engine: PlatformEngine,
    tray: Mutex<Option<TrayHandle>>,
    state: Arc<Mutex<DeviceState>>,
    refresh_id: AtomicU64,
    settings: Mutex<AppSettings>,
    device_scan: Arc<Mutex<ScanSlot>>,
    file_scan: Arc<Mutex<ScanSlot>>,
    monitor_state: Mutex<MonitorState>,
    monitor_cv: Condvar,
    diagnostics: Arc<Mutex<DiagnosticsLog>>,
    eject_diagnosis: Arc<Mutex<Option<EjectDiagnosis>>>,
    relaunching_admin: AtomicBool,
}

impl AppController {
    pub fn new(ui_weak: Weak<AppWindow>, initial_settings: AppSettings) -> Arc<Self> {
        let mon = MonitorState {
            auto_refresh: initial_settings.auto_refresh,
            ..Default::default()
        };
        Arc::new(Self {
            ui_weak,
            engine: PlatformEngine::new(),
            tray: Mutex::new(None),
            state: Default::default(),
            refresh_id: AtomicU64::new(0),
            settings: Mutex::new(initial_settings),
            device_scan: Default::default(),
            file_scan: Default::default(),
            monitor_state: Mutex::new(mon),
            monitor_cv: Condvar::new(),
            diagnostics: Arc::new(Mutex::new(DiagnosticsLog::default())),
            eject_diagnosis: Arc::new(Mutex::new(None)),
            relaunching_admin: AtomicBool::new(false),
        })
    }

    pub fn attach_tray(&self, handle: TrayHandle) {
        if let Ok(mut guard) = self.tray.lock() {
            *guard = Some(handle);
        }
    }

    fn reset_monitor_backoff(&self, wake_now: bool) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.consecutive_idle_ticks = 0;
            st.next_interval = REFRESH_OCCUPIED;
            if wake_now {
                st.wake_immediate = true;
            }
            self.monitor_cv.notify_all();
        }
    }

    /// 窗口显隐状态变更：隐藏回托盘时后台实时监测线程彻底阻塞休眠（0% CPU）
    pub fn set_window_visible(&self, visible: bool) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.window_visible = visible;
            if visible {
                st.consecutive_idle_ticks = 0;
                st.next_interval = REFRESH_OCCUPIED;
                st.wake_immediate = true;
            }
            self.monitor_cv.notify_all();
        }
    }

    pub fn set_active_tab(&self, tab: i32) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.active_tab = tab;
            if tab != 2 {
                st.consecutive_idle_ticks = 0;
                st.next_interval = REFRESH_OCCUPIED;
                st.wake_immediate = true;
            }
            self.monitor_cv.notify_all();
        }
    }

    pub fn set_auto_refresh(&self, enabled: bool) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.auto_refresh = enabled;
            if enabled {
                st.consecutive_idle_ticks = 0;
                st.next_interval = REFRESH_OCCUPIED;
                st.wake_immediate = true;
            }
            self.monitor_cv.notify_all();
        }
        if let Ok(mut cfg) = self.settings.lock() {
            cfg.auto_refresh = enabled;
            cfg.save();
        }
        let msg = if enabled {
            "已开启实时刷新"
        } else {
            "已关闭实时刷新"
        };
        self.set_status(msg.into(), false);
    }

    pub fn set_theme_mode(&self, mode: ThemeMode) {
        if let Ok(mut cfg) = self.settings.lock() {
            cfg.set_theme_mode(mode);
            cfg.save();
        }
        self.set_status(
            format!("外观主题已切换为「{}」", mode.display_label()),
            false,
        );
    }

    pub fn theme_mode(&self) -> ThemeMode {
        self.settings
            .lock()
            .map(|cfg| cfg.effective_theme_mode())
            .unwrap_or(ThemeMode::System)
    }

    pub fn set_probe_ms(&self, ms: u64) {
        let clamped = ms.clamp(200, 3000);
        if let Ok(mut cfg) = self.settings.lock() {
            cfg.probe_ms = clamped;
            cfg.save();
        }
        self.set_status(format!("写入检测时长已设为 {clamped} ms"), false);
    }

    pub fn set_auto_start(&self, enabled: bool) {
        match system::set_autostart(enabled) {
            Ok(()) => {
                self.set_status(
                    if enabled {
                        "已开启开机自动启动"
                    } else {
                        "已关闭开机自动启动"
                    }
                    .into(),
                    false,
                );
            }
            Err(err) => {
                // 回滚 UI 开关状态以与系统实际状态一致
                let actual = system::is_autostart_enabled();
                let ui_weak = self.ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.set_auto_start(actual);
                    }
                });
                self.set_status(format!("开机自启设置失败：{err}"), true);
            }
        }
    }

    pub fn set_start_as_admin(&self, enabled: bool) {
        if let Ok(mut cfg) = self.settings.lock() {
            cfg.start_as_admin = enabled;
            cfg.save();
        }
        let msg = if enabled {
            if system::is_elevated() {
                "已开启默认管理员身份启动"
            } else {
                "已开启默认管理员启动（可点击「立即提权重启」马上生效）"
            }
        } else {
            "已关闭默认管理员身份启动"
        };
        self.set_status(msg.into(), false);
    }

    pub fn set_context_menu(&self, enabled: bool) {
        let result = system::set_context_menu(enabled);
        let state = system::context_menu_state();
        let is_enabled = state != system::ContextMenuState::Disabled;
        let is_stale = state == system::ContextMenuState::EnabledStale;
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_context_menu_enabled(is_enabled);
                ui.set_context_menu_stale(is_stale);
            }
        });
        match result {
            Ok(()) => {
                self.set_status(
                    if enabled {
                        "已注册资源管理器右键菜单「使用 unhold 查看占用」"
                    } else {
                        "已移除资源管理器右键菜单"
                    }
                    .into(),
                    false,
                );
            }
            Err(err) => {
                self.set_status(format!("右键菜单配置失败：{err}"), true);
            }
        }
    }

    pub fn relaunch_as_admin(self: &Arc<Self>) {
        self.relaunch_as_admin_with_scan(None);
    }

    pub fn relaunch_as_admin_with_scan(self: &Arc<Self>, scan_path: Option<String>) {
        if system::is_elevated() {
            self.set_status("当前已以管理员身份运行".into(), false);
            return;
        }
        if self
            .relaunching_admin
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            self.set_status("提权请求进行中，请查看系统授权弹窗".into(), false);
            return;
        }
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            #[cfg(target_os = "linux")]
            ctrl.set_status("正在请求系统管理员授权...".into(), false);

            let res = system::relaunch_as_admin(false, scan_path.as_deref());
            ctrl.relaunching_admin.store(false, Ordering::Release);

            match res {
                Ok(()) => {
                    // Windows 下 ShellExecuteW("runas") 返回成功即表示用户已点“是”且新进程已启动；
                    // Linux 下由新进程通过 UNHOLD_REPLACE_SOCK 通知旧实例退出，避免取消密码框后窗口消失
                    #[cfg(windows)]
                    {
                        ctrl.set_window_visible(false);
                        let _ = slint::quit_event_loop();
                    }
                }
                Err(system::RelaunchError::DeveloperModeRequired { summary, detail }) => {
                    ctrl.set_status(summary, true);
                    ctrl.show_info_dialog("请检查开发者模式的授权状态", detail);
                }
                Err(system::RelaunchError::Cancelled(msg)) => {
                    ctrl.set_status(msg, false);
                }
                Err(system::RelaunchError::Failed(msg)) => {
                    ctrl.set_status(msg.clone(), true);
                    #[cfg(target_os = "linux")]
                    ctrl.show_info_dialog("管理员提权启动失败", msg);
                }
            }
        });
    }

    pub fn mark_device_locks_closed(&self) {
        self.device_scan.lock().unwrap().reset();
        if let Ok(mut st) = self.monitor_state.lock() {
            st.device_locks_open = false;
            st.user_collapsed_locks = true;
            self.monitor_cv.notify_all();
        }
    }

    /// 启动前台实时监测线程：
    /// - 主窗口不可见 / 关闭自动刷新 / 停留在设置页时，通过 Condvar 彻底阻塞休眠（0% CPU）
    /// - 主窗口可见时按写入/占用/空闲状态自适应调整刷新间隔（1s ~ 5s），批量采样多设备并跳过执行中设备
    pub fn start_live_monitor(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("unhold-live-monitor".into())
            .spawn(move || {
                loop {
                    let snapshot = {
                        let mut st = match ctrl.monitor_state.lock() {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                        while !st.window_visible || !st.auto_refresh || st.active_tab == 2 {
                            st = match ctrl.monitor_cv.wait(st) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if st.wake_immediate {
                            st.wake_immediate = false;
                        } else {
                            let wait_for = st.next_interval;
                            let (mut g, _) = match ctrl.monitor_cv.wait_timeout(st, wait_for) {
                                Ok(res) => res,
                                Err(_) => return,
                            };
                            if !g.window_visible || !g.auto_refresh || g.active_tab == 2 {
                                continue;
                            }
                            g.wake_immediate = false;
                            st = g;
                        }
                        (st.active_tab, st.device_locks_open)
                    };

                    let (active_tab, device_locks_open) = snapshot;
                    if active_tab == 0 {
                        ctrl.live_tick_devices(device_locks_open);
                    } else if active_tab == 1 {
                        ctrl.live_tick_file();
                    }
                    ctrl.update_monitor_interval(active_tab, device_locks_open);
                }
            });
    }

    fn update_monitor_interval(&self, active_tab: i32, device_locks_open: bool) {
        let is_writing_or_busy = {
            let state = self.state.lock().unwrap();
            !state.busy.is_empty() || state.probes.values().any(IoProbeSample::is_active)
        };
        let (has_holders, locks_visible) = if active_tab == 0 && device_locks_open {
            (!self.device_scan.lock().unwrap().entries.is_empty(), true)
        } else if active_tab == 1 {
            let slot = self.file_scan.lock().unwrap();
            (!slot.entries.is_empty(), slot.request.is_some())
        } else {
            (false, false)
        };
        if let Ok(mut st) = self.monitor_state.lock() {
            st.next_interval = compute_refresh_interval(
                is_writing_or_busy,
                has_holders,
                locks_visible,
                &mut st.consecutive_idle_ticks,
            );
        }
    }

    fn live_tick_devices(&self, open: bool) {
        let (devices, busy_keys): (Vec<RemovableDevice>, HashSet<String>) = {
            let state = self.state.lock().unwrap();
            (state.devices.clone(), state.busy.keys().cloned().collect())
        };
        let request = if open {
            let mut slot = self.device_scan.lock().unwrap();
            let target_busy = slot.request.as_ref().is_some_and(|req| {
                matches!(&req.target, LockTarget::Device(d) if busy_keys.contains(d.operation_key()))
            });
            if target_busy { None } else { slot.refresh() }
        } else {
            None
        };

        let probe_targets: Vec<RemovableDevice> = devices
            .into_iter()
            .filter(|dev| !busy_keys.contains(dev.operation_key()))
            .filter(|dev| {
                !request.as_ref().is_some_and(
                    |req| matches!(&req.target, LockTarget::Device(d) if d.same_medium(dev)),
                )
            })
            .collect();

        if let Some(req) = request {
            self.scan_with_probe(req, 150, true);
        }
        if !probe_targets.is_empty() {
            let samples = self.engine.probe_devices_write(&probe_targets, 150);
            for (dev, res) in probe_targets.iter().zip(samples) {
                self.record_probe(dev, res.ok());
            }
            self.push_devices_to_ui();
        }
    }

    fn live_tick_file(&self) {
        let request = self.file_scan.lock().unwrap().refresh();
        if let Some(req) = request {
            self.scan_with_probe(req, 150, true);
        }
    }

    pub fn refresh_devices(self: &Arc<Self>) {
        self.reset_monitor_backoff(false);
        let ctrl = self.clone();
        let refresh = self.refresh_id.fetch_add(1, Ordering::Relaxed) + 1;
        thread::spawn(move || {
            let result = ctrl.engine.list_removable_devices();
            let _ = slint::invoke_from_event_loop(move || {
                if ctrl.refresh_id.load(Ordering::Relaxed) != refresh {
                    return;
                }
                let list = match result {
                    Ok(list) => list,
                    Err(err) => {
                        ctrl.set_status(format!("刷新设备列表失败，{err}"), true);
                        return;
                    }
                };
                let busy = {
                    let mut state = ctrl.state.lock().unwrap();
                    let keys: HashSet<_> = list.iter().map(device_key).collect();
                    state.probes.retain(|key, _| keys.contains(key));
                    state.devices = list.clone();
                    state.busy.keys().cloned().collect::<HashSet<_>>()
                };
                let diag_gone = ctrl
                    .eject_diagnosis
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|d| !list.iter().any(|live| device_key(live) == d.device_key));
                if diag_gone {
                    ctrl.dismiss_eject_diagnosis();
                }
                ctrl.push_devices_to_ui();
                let mut slot = ctrl.device_scan.lock().unwrap();
                let matched_live = slot.request.as_ref().and_then(|req| match &req.target {
                    LockTarget::Device(d) => list.iter().find(|live| live.same_medium(d)).cloned(),
                    _ => None,
                });
                if let Some(live) = matched_live {
                    let visible = {
                        let st = ctrl.monitor_state.lock().unwrap();
                        st.window_visible && st.device_locks_open
                    };
                    if visible
                        && !busy.contains(live.operation_key())
                        && let Some(req) = slot.refresh_target(LockTarget::Device(live))
                    {
                        drop(slot);
                        let c = ctrl.clone();
                        thread::spawn(move || c.scan(req, true));
                    }
                    return;
                }
                slot.reset();
                drop(slot);
                if let Some(ui) = ctrl.ui_weak.upgrade() {
                    ui.set_show_device_locks(false);
                }
                let auto_open = {
                    let st = ctrl.monitor_state.lock().unwrap();
                    st.window_visible && !st.user_collapsed_locks
                };
                if auto_open
                    && let Some(first) =
                        list.into_iter().find(|d| !busy.contains(d.operation_key()))
                {
                    ctrl.open_device_locks(first, true);
                }
            });
        });
    }

    pub fn inspect_device(self: &Arc<Self>, key: String) {
        let Some(dev) = self.find_cached_device(&key) else {
            self.set_status("设备已变化，请刷新".into(), true);
            return;
        };
        self.open_device_locks(dev, false);
    }

    fn open_device_locks(self: &Arc<Self>, dev: RemovableDevice, silent: bool) {
        {
            let mut st = self.monitor_state.lock().unwrap();
            st.device_locks_open = true;
            st.user_collapsed_locks = false;
            st.consecutive_idle_ticks = 0;
            st.next_interval = REFRESH_OCCUPIED;
            self.monitor_cv.notify_all();
        }
        let target = LockTarget::Device(dev.clone());
        let (same_target, req) = {
            let mut slot = self.device_scan.lock().unwrap();
            let same_target = slot.has_same_target(&target);
            let Some(req) = slot.begin_manual_scan(target) else {
                return;
            };
            (same_target, req)
        };
        if let Some(ui) = self.ui_weak.upgrade() {
            ui.set_selected_device_id(SharedString::from(device_key(&dev)));
            let state = self.state.lock().unwrap();
            let task = state.busy.get(dev.operation_key());
            ui.set_selected_device_busy(task.is_some());
            ui.set_selected_device_waiting(task.is_some_and(|t| t.cancel.is_some()));
            drop(state);
            ui.set_selected_device_label(SharedString::from(&dev.display_name));
            if !same_target {
                ui.set_device_lock_rows(ModelRc::default());
                ui.set_device_inaccessible_count(0);
                ui.set_device_lock_summary(SharedString::from("正在扫描占用..."));
            }
            ui.set_show_device_locks(true);
        }
        let ctrl = self.clone();
        thread::spawn(move || ctrl.scan(req, silent));
    }

    fn scan(&self, req: ScanRequest, silent: bool) {
        self.scan_with_probe(req, 250, silent);
    }

    fn scan_with_probe(&self, req: ScanRequest, probe_ms: u64, silent: bool) {
        let result = self.scan_and_record(&req.target, probe_ms);
        self.apply_scan(req, result, silent);
    }

    fn scan_and_record(
        &self,
        target: &LockTarget,
        probe_ms: u64,
    ) -> Result<ScanResult, UnholdError> {
        let result = scan_with_activity(&self.engine, target, probe_ms);
        if let Ok(mut diag) = self.diagnostics.lock() {
            match &result {
                Ok(scan) => diag.record_scan_ok(
                    scan.scan_duration_ms,
                    scan.entries.len(),
                    scan.probe_error.as_deref(),
                ),
                Err(err) => diag.record_scan_err(err),
            }
        }
        result
    }

    pub fn cancel_device_task(&self, key: String) {
        let cancelled = self.state.lock().unwrap().cancel_task_by_key(&key);
        if let Some(name) = cancelled {
            self.push_devices_to_ui();
            self.set_status(format!("正在取消等待 {name} 自动弹出..."), false);
        }
    }

    fn enable_task_cancel(&self, dev: &RemovableDevice, label: &str) -> Arc<AtomicBool> {
        let flag = self.state.lock().unwrap().enable_cancel(dev, label);
        self.push_devices_to_ui();
        flag
    }

    fn update_busy_label(&self, dev: &RemovableDevice, label: String) {
        self.state.lock().unwrap().update_busy_label(dev, label);
        self.push_devices_to_ui();
    }

    fn run_device_task(
        self: &Arc<Self>,
        key: String,
        label: &str,
        task: impl FnOnce(&Arc<Self>, &RemovableDevice) -> Result<(), UnholdError> + Send + 'static,
    ) {
        let Some(dev) = self.find_cached_device(&key) else {
            self.set_status("原设备已移除或更换，正在刷新".into(), true);
            self.notify_tray("unhold — 设备已变化", "已停止操作，正在刷新列表", true);
            self.refresh_devices();
            return;
        };
        if !self.state.lock().unwrap().reserve(&dev, label) {
            self.set_status("同一物理设备已有任务运行".into(), true);
            return;
        }
        self.push_devices_to_ui();
        let ctrl = self.clone();
        thread::spawn(move || {
            let result = task(&ctrl, &dev);
            ctrl.state.lock().unwrap().busy.remove(dev.operation_key());
            ctrl.push_devices_to_ui();
            if let Err(err) = result {
                if let Ok(mut diag) = ctrl.diagnostics.lock() {
                    diag.push_event(format!("设备操作中止: {}", diagnostic_error(&err)));
                }
                ctrl.set_status(format!("{} 操作中止，{err}", dev.display_name), true);
                ctrl.notify_tray("unhold — 设备操作中止", &err.to_string(), true);
            }
        });
    }

    pub fn show_device_details(&self, key: String) {
        let (dev, probe) = {
            let state = self.state.lock().unwrap();
            let Some(dev) = state.devices.iter().find(|d| device_key(d) == key).cloned() else {
                self.set_status("原设备已移除或更换，请刷新".into(), true);
                return;
            };
            let probe = state.probes.get(&key).copied();
            (dev, probe)
        };
        let detail = format_device_details(&dev, probe);
        self.show_info_dialog("设备详细信息", detail);
    }

    pub fn eject_all_devices(self: &Arc<Self>) {
        let (targets, mut skipped) = self.state.lock().unwrap().reserve_batch();

        if targets.is_empty() {
            let msg = if skipped.is_empty() {
                "当前没有可弹出的设备"
            } else {
                "所有设备都已有任务运行"
            };
            self.set_status(msg.into(), false);
            return;
        }

        self.dismiss_eject_diagnosis();
        self.push_devices_to_ui();
        let total = targets.len();
        self.set_status(format!("正在批量安全弹出 {total} 个设备..."), false);

        let ctrl = Arc::clone(self);
        let (sender, results) = std::sync::mpsc::channel();
        for dev in targets {
            let ctrl = Arc::clone(self);
            let sender = sender.clone();
            thread::spawn(move || {
                let result = ctrl.eject_when_ready(&dev);
                let _ = sender.send((dev, result));
            });
        }
        drop(sender);
        thread::spawn(move || {
            let mut fail_lines = Vec::new();
            let mut ok_lines = Vec::new();
            let mut completed = 0;

            for (dev, res) in results {
                completed += 1;
                ctrl.state.lock().unwrap().busy.remove(dev.operation_key());
                ctrl.push_devices_to_ui();
                match res {
                    Ok(None) => {
                        skipped.push(format!("– {} — 已取消等待", dev.display_name));
                        ctrl.finish_wait_cancelled(&dev);
                    }
                    Ok(Some(outcome)) => {
                        ctrl.set_status(
                            format!("{} · {}", dev.display_name, outcome.message),
                            false,
                        );
                        ctrl.refresh_devices();
                        ok_lines.push(format!("✓ {} — {}", dev.display_name, outcome.message));
                    }
                    Err(err) => {
                        ctrl.present_eject_failure(&dev, &err);
                        fail_lines.push(format!("✗ {} — {err}", dev.display_name));
                    }
                }
            }

            if completed != total {
                ctrl.set_status("部分设备的弹出任务异常中止，请勿拔出".into(), true);
                return;
            }
            let ok_count = ok_lines.len();
            if fail_lines.is_empty() && skipped.is_empty() {
                let msg = format!("批量安全弹出完成：全部 {ok_count} 个设备已安全移除");
                ctrl.set_status(msg.clone(), false);
                ctrl.notify_tray("unhold — 批量安全弹出完成", &msg, false);
            } else {
                let headline = format!(
                    "批量安全弹出完成：成功 {ok_count} 个，失败 {} 个，跳过 {} 个",
                    fail_lines.len(),
                    skipped.len()
                );
                let has_failures = !fail_lines.is_empty();
                ctrl.set_status(headline.clone(), has_failures);
                ctrl.notify_tray("unhold — 批量安全弹出完成", &headline, has_failures);
                if fail_lines.len() > 1 {
                    let mut report = vec![headline, String::new()];
                    report.extend(ok_lines);
                    report.extend(fail_lines);
                    report.extend(skipped);
                    ctrl.show_info_dialog("批量安全弹出结果", report.join("\n"));
                }
            }
        });
    }

    pub fn eject_device(self: &Arc<Self>, key: String) {
        self.dismiss_eject_diagnosis_for_key(&key);
        self.run_device_task(key, "弹出中...", |ctrl, dev| {
            match ctrl.eject_when_ready(dev) {
                Ok(Some(outcome)) => {
                    let msg = format!("{} · {}", dev.display_name, outcome.message);
                    ctrl.set_status(msg.clone(), false);
                    ctrl.notify_tray("unhold — 安全弹出完成", &msg, false);
                    ctrl.refresh_devices();
                    Ok(())
                }
                Ok(None) => {
                    ctrl.finish_wait_cancelled(dev);
                    Ok(())
                }
                Err(err) => {
                    ctrl.present_eject_failure(dev, &err);
                    Err(err)
                }
            }
        });
    }

    fn device_activity(&self, dev: &RemovableDevice, ms: u64) -> Result<ScanResult, UnholdError> {
        let target = LockTarget::Device(dev.clone());
        let scan = self.scan_and_record(&target, ms)?;
        self.record_probe(dev, scan_sample(&scan));
        if scan.probe_error.is_some() {
            return Err(UnholdError::Busy {
                message: "写入状态未知，已停止弹出".into(),
                scan: Some(Box::new(scan)),
            });
        }
        // 等待期间实时监测会跳过忙盘，直接复用本轮结果更新已展开的占用列表。
        let request = self.device_scan.lock().unwrap().refresh_target(target);
        if let Some(req) = request {
            self.apply_scan(req, Ok(scan.clone()), true);
        }
        Ok(scan)
    }

    // 同一次点击只进入一轮自动释放。之后只观察占用变化并尝试正常卸载。
    fn eject_when_ready(&self, dev: &RemovableDevice) -> Result<Option<EjectOutcome>, UnholdError> {
        let start = Instant::now();
        let mut options = SafeEjectOptions {
            release_safe: true,
            force: false,
            probe_ms: self.settings.lock().unwrap().probe_ms,
        };
        confirm_device(&self.engine, dev)?;
        let mut result = unhold_core::require_idle(self.device_activity(dev, 150)?).map(drop);
        let mut waited_for_holders = false;
        loop {
            let err = match result {
                Ok(()) => {
                    let attempt = safe_eject_device(&self.engine, dev, options);
                    options.release_safe = false;
                    match attempt {
                        Ok(outcome) => return Ok(Some(outcome)),
                        Err(err) => err,
                    }
                }
                Err(err) => err,
            };
            let scan = match &err {
                UnholdError::ActiveWriteBlocked {
                    scan: Some(scan), ..
                } => scan,
                UnholdError::Busy {
                    scan: Some(scan), ..
                } if !scan.entries.is_empty()
                    && (!waited_for_holders || office_holder(scan).is_some()) =>
                {
                    waited_for_holders = true;
                    scan
                }
                _ => return Err(err),
            };
            let volume = self.state.lock().unwrap().wait_volume(dev, scan);
            let Some(volume) = volume else {
                return Err(err);
            };
            if !self.wait_for_idle(&volume, scan, options.release_safe, start)? {
                return Ok(None);
            }
            // 等待的是另一分区时，原卷的采样已经过期。
            result = if dev.same_medium(&volume) {
                Ok(())
            } else {
                unhold_core::require_idle(self.device_activity(dev, 150)?).map(drop)
            };
        }
    }

    fn wait_for_idle(
        &self,
        dev: &RemovableDevice,
        initial: &ScanResult,
        allow_release: bool,
        start: Instant,
    ) -> Result<bool, UnholdError> {
        let writing = initial.has_active_write();
        let label = if writing {
            "等待写入结束"
        } else {
            "等待释放占用"
        };
        let cancel = self.enable_task_cancel(dev, label);
        let announce = |msg: String| {
            self.set_status(msg.clone(), false);
            if !self.monitor_state.lock().unwrap().window_visible {
                self.notify_tray("unhold — 等待安全弹出", &msg, false);
            }
        };
        if writing {
            announce(format!("{} 正在写入，完成后将自动弹出", dev.display_name));
        }

        let mut wait = EjectWait::new(writing);
        let mut shown_holders = false;
        let mut announced_office = false;
        let mut scan = initial.clone();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(false);
            }
            if start.elapsed() >= EJECT_WAIT_LIMIT {
                if !scan.has_active_write() && office_holder(&scan).is_some() {
                    return Err(UnholdError::Busy {
                        message: "等待关闭文档超时".into(),
                        scan: Some(Box::new(scan)),
                    });
                }
                return Err(UnholdError::System(
                    "自动弹出等待超时，请检查设备写入和占用情况".into(),
                ));
            }
            let elapsed = format_elapsed_compact(start.elapsed());
            let step = wait.observe(&scan, allow_release, Instant::now());
            if !shown_holders && matches!(step, WaitStep::Office(_) | WaitStep::Holders(_)) {
                self.show_eject_holders(dev, &scan);
                if matches!(step, WaitStep::Holders(_)) {
                    announce(format!(
                        "请释放 {} 上的占用，完成后将自动弹出",
                        dev.display_name
                    ));
                }
                shown_holders = true;
            }
            let label = match step {
                WaitStep::Writing if scan.device_write_bps > 0 => {
                    format!("等待写入 {elapsed} · {}", scan.rate_label())
                }
                WaitStep::Writing => format!("等待 I/O {elapsed}"),
                WaitStep::Flush => {
                    self.update_busy_label(dev, format!("刷盘中 {elapsed}"));
                    confirm_device(&self.engine, dev)?;
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(false);
                    }
                    self.engine.flush_device_cache(dev)?;
                    format!("确认空闲 {elapsed}")
                }
                WaitStep::ConfirmIdle => format!("确认空闲 {elapsed}"),
                WaitStep::Office(app) => {
                    if !announced_office {
                        announce(format!(
                            "请在 {app} 中保存并关闭 {} 上的文档，释放后将自动弹出",
                            dev.display_name
                        ));
                        announced_office = true;
                    }
                    format!("等待关闭文档 · {elapsed}")
                }
                WaitStep::Holders(seconds) => {
                    format!("等待释放 {} 个占用 · 剩 {seconds}s", scan.entries.len())
                }
                WaitStep::TimedOut => {
                    return Err(UnholdError::Busy {
                        message: "等待释放占用超时".into(),
                        scan: Some(Box::new(scan)),
                    });
                }
                WaitStep::Ready => {
                    let ready = self.state.lock().unwrap().begin_final_eject(dev);
                    self.push_devices_to_ui();
                    return Ok(ready);
                }
            };
            self.update_busy_label(dev, label);
            if cancel.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let next =
                confirm_device(&self.engine, dev).and_then(|()| self.device_activity(dev, 500));
            if cancel.load(Ordering::Relaxed) {
                return Ok(false);
            }
            scan = next?;
        }
    }

    fn finish_wait_cancelled(&self, dev: &RemovableDevice) {
        if let Ok(mut diag) = self.diagnostics.lock() {
            diag.push_event("用户取消等待自动弹出");
        }
        let msg = format!("已取消等待 {} 自动弹出", dev.display_name);
        self.set_status(msg.clone(), false);
        if !self.monitor_state.lock().unwrap().window_visible {
            self.notify_tray("unhold — 已取消自动弹出", &msg, false);
        }
    }

    fn present_eject_failure(&self, dev: &RemovableDevice, err: &UnholdError) {
        let hidden = !self.monitor_state.lock().unwrap().window_visible;
        if hidden {
            self.set_active_tab(0);
            self.set_window_visible(true);
        }
        let attached_scan = match err {
            UnholdError::Busy { scan, .. } | UnholdError::ActiveWriteBlocked { scan, .. } => {
                scan.as_deref()
            }
            _ => None,
        };
        // 整盘弹出可能被另一个分区拦截，不能把该卷的占用挂在原卷名下。
        let volume = attached_scan.and_then(|scan| {
            self.state
                .lock()
                .unwrap()
                .scanned_volume(dev, scan)
                .cloned()
        });
        let dev = volume.as_ref().unwrap_or(dev);
        let diag = build_eject_diagnosis(dev, err);
        let ui_title = diag.title.clone();
        let ui_reason = diag.reason.clone();
        let ui_suggestion = diag.suggestion.clone();
        let ui_dev_id = diag.device_key.clone();
        *self.eject_diagnosis.lock().unwrap() = Some(diag);

        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_eject_diag_device_id(SharedString::from(ui_dev_id));
                ui.set_eject_diag_title(SharedString::from(ui_title));
                ui.set_eject_diag_reason(SharedString::from(ui_reason));
                ui.set_eject_diag_suggestion(SharedString::from(ui_suggestion));
                ui.set_eject_diag_visible(true);
                if hidden {
                    ui.set_active_tab(0);
                    let _ = ui.show();
                    crate::sync_native_window_theme(
                        &ui,
                        ThemeMode::from_ui_index(ui.get_theme_mode()),
                        None,
                    );
                }
            }
        });

        // 若核心层已返回失败时刻的精确扫描结果，直接灌入并展开占用列表方便一键处理
        if let Some(scan) = attached_scan.filter(|_| volume.is_some()) {
            self.show_eject_holders(dev, scan);
        }
    }

    fn show_eject_holders(&self, dev: &RemovableDevice, scan: &ScanResult) {
        let req = {
            let mut slot = self.device_scan.lock().unwrap();
            if slot.elevated_pending() {
                return;
            }
            let mut st = self.monitor_state.lock().unwrap();
            st.device_locks_open = true;
            st.user_collapsed_locks = false;
            st.consecutive_idle_ticks = 0;
            st.next_interval = REFRESH_OCCUPIED;
            self.monitor_cv.notify_all();
            slot.begin_refresh_keep_visible(LockTarget::Device(dev.clone()))
        };
        self.apply_scan(req, Ok(scan.clone()), true);
    }

    pub fn dismiss_eject_diagnosis(&self) {
        *self.eject_diagnosis.lock().unwrap() = None;
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_eject_diag_visible(false);
                ui.set_eject_diag_device_id(SharedString::default());
            }
        });
    }

    fn dismiss_eject_diagnosis_for_key(&self, key: &str) {
        let should_clear = self
            .eject_diagnosis
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|d| d.device_key == key);
        if should_clear {
            self.dismiss_eject_diagnosis();
        }
    }

    pub fn copy_eject_diagnosis(&self) {
        let report = self
            .eject_diagnosis
            .lock()
            .unwrap()
            .as_ref()
            .map(|d| d.report.clone());
        let Some(report) = report else {
            return;
        };
        match system::copy_to_clipboard(&report) {
            Ok(()) => self.set_status("已复制弹出失败诊断信息到剪贴板".into(), false),
            Err(_) => self.show_info_dialog("弹出失败诊断信息", report),
        }
    }

    pub fn repair_device(self: &Arc<Self>, key: String, fast: bool) {
        self.run_device_task(
            key,
            if fast { "快修中..." } else { "修复中..." },
            move |ctrl, dev| {
                confirm_device(&ctrl.engine, dev)?;
                let sample = ctrl.engine.probe_device_write(dev, 300)?;
                if sample.is_active() {
                    return Err(UnholdError::Busy {
                        message: "设备仍有写入或在途 I/O，请稍后再修复".into(),
                        scan: None,
                    });
                }
                confirm_device(&ctrl.engine, dev)?;
                ctrl.set_status(format!("正在修复 {}，请勿拔出", dev.display_name), false);
                let result = ctrl.engine.repair_device(dev, fast);
                ctrl.refresh_devices();
                let outcome = result?;
                ctrl.set_status(outcome.summary.clone(), false);
                ctrl.notify_tray("unhold — 磁盘扫描修复", &outcome.summary, false);
                ctrl.show_info_dialog(
                    "磁盘扫描修复结果",
                    format!("{}\n\n{}", outcome.summary, outcome.details),
                );
                Ok(())
            },
        );
    }

    pub fn invalidate_file_scan(&self) {
        self.file_scan.lock().unwrap().reset();
        if let Some(ui) = self.ui_weak.upgrade() {
            ui.set_file_has_scanned(false);
            ui.set_file_lock_rows(ModelRc::default());
            ui.set_file_lock_summary(SharedString::default());
            ui.set_file_inaccessible_count(0);
        }
    }

    pub fn scan_file_path(self: &Arc<Self>, raw_path: String) {
        let trimmed = raw_path.trim().trim_matches('"');
        if trimmed.is_empty() {
            self.invalidate_file_scan();
            return;
        }
        self.start_file_scan(LockTarget::from_path(trimmed));
    }

    pub fn scan_file_paths(self: &Arc<Self>, mut paths: Vec<PathBuf>) {
        paths.retain(|p| !p.as_os_str().is_empty());
        if !paths.is_empty() {
            self.start_file_scan(LockTarget::from_paths(paths));
        }
    }

    pub fn rescan_files(self: &Arc<Self>) {
        let target = self.file_scan.lock().unwrap().multi_target().cloned();
        if let Some(target) = target {
            self.start_file_scan(target);
        }
    }

    fn start_file_scan(self: &Arc<Self>, target: LockTarget) {
        if !self.file_scan.lock().unwrap().has_same_target(&target) {
            self.invalidate_file_scan();
        }
        let label = target.display_label();
        if let Some(ui) = self.ui_weak.upgrade() {
            ui.set_drop_ticks(0);
            if let LockTarget::Multiple(paths) = &target {
                ui.set_file_multi_count(paths.len() as i32);
                ui.set_file_multi_label(label.as_str().into());
                ui.set_target_file_path(SharedString::default());
            } else {
                ui.set_file_multi_count(0);
                ui.set_file_multi_label(SharedString::default());
                ui.set_target_file_path(label.as_str().into());
            }
        }
        let Some(req) = self.file_scan.lock().unwrap().begin_manual_scan(target) else {
            return;
        };
        self.reset_monitor_backoff(false);
        self.set_status(format!("正在扫描占用：{label}"), false);
        let ctrl = self.clone();
        thread::spawn(move || ctrl.scan(req, false));
    }

    pub fn delete_target_path(self: &Arc<Self>, raw_path: String, use_trash: bool) {
        let trimmed = raw_path.trim().trim_matches('"').to_string();
        if trimmed.is_empty() {
            return;
        }
        let req = {
            let mut slot = self.file_scan.lock().unwrap();
            if slot.multi_target().is_some() {
                self.set_status("多目标扫描不支持删除，请先指定单个路径".into(), true);
                return;
            }
            slot.begin(LockTarget::from_path(&trimmed))
        };
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let path = PathBuf::from(&trimmed);
            ctrl.set_status(format!("正在检查并安全删除：{trimmed}"), false);
            match safe_delete_path(&ctrl.engine, &path, use_trash, true) {
                Ok(outcome) => {
                    let verb = if outcome.moved_to_trash {
                        "已安全解锁并移入回收站"
                    } else {
                        "已安全解锁并永久删除"
                    };
                    ctrl.set_status(format!("{verb}：{}", outcome.path.display()), false);
                    let ui_weak = ctrl.ui_weak.clone();
                    let slot = ctrl.file_scan.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        let mut slot = slot.lock().unwrap();
                        if !slot.current(req.batch) {
                            return;
                        }
                        slot.reset();
                        drop(slot);
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_file_inaccessible_count(0);
                            ui.set_file_lock_rows(ModelRc::from(Rc::new(VecModel::default())));
                            ui.set_file_lock_summary(SharedString::from("目标已成功移除。"));
                        }
                    });
                }
                Err(UnholdError::ActiveWriteBlocked {
                    write_bps,
                    in_flight_io,
                    scan,
                }) => {
                    let result = scan
                        .map(|s| *s)
                        .ok_or_else(|| UnholdError::System("检测到写入，请重新扫描".into()));
                    ctrl.apply_scan(req, result, true);
                    ctrl.show_active_write_dialog(
                        "高危拦截：文件正在被写入",
                        format!(
                            "目标文件当前存在活跃写入（{}，在途 I/O {}），已拦截删除操作。",
                            format_rate(write_bps),
                            in_flight_io
                        ),
                    );
                }
                Err(UnholdError::Busy { message, scan }) => {
                    let result = scan.map(|s| *s).ok_or_else(|| UnholdError::Busy {
                        message: message.clone(),
                        scan: None,
                    });
                    ctrl.apply_scan(req, result, true);
                    ctrl.set_status(format!("删除遇阻：{message}"), true);
                }
                Err(err) => ctrl.apply_scan(req, Err(err), false),
            }
        });
    }

    fn displayed_entry(&self, batch: i32, pid: u32) -> Option<(LockTarget, LockEntry)> {
        let entry = [&self.device_scan, &self.file_scan]
            .into_iter()
            .find_map(|slot| slot.lock().unwrap().lookup(batch, pid));
        if entry.is_none() {
            self.set_status("扫描结果已更新，请核对后重试".into(), true);
        }
        entry
    }

    pub fn open_process_location(self: &Arc<Self>, batch: i32, pid: u32) {
        let Some((_, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        let Some(path) = entry.exe_path else {
            self.set_status("未能获取该进程的程序路径".into(), true);
            return;
        };
        let ctrl = self.clone();
        thread::spawn(move || {
            if let Err(err) = system::open_process_location(&path) {
                ctrl.set_status(format!("无法打开程序位置，{err}"), true);
            }
        });
    }

    pub fn copy_text(&self, text: String, label: String) {
        if text.is_empty() {
            self.set_status(format!("没有可复制的{label}"), true);
            return;
        }
        match system::copy_to_clipboard(&text) {
            Ok(()) => self.set_status(format!("已复制{label}"), false),
            Err(err) => self.set_status(format!("复制{label}失败：{err}"), true),
        }
    }

    pub fn copy_process_exe_path(&self, batch: i32, pid: u32) {
        let Some((_, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        let Some(path) = entry.exe_path else {
            self.set_status("未能获取该进程的程序路径".into(), true);
            return;
        };
        self.copy_text(path.display().to_string(), "程序路径".into());
    }

    pub fn copy_process_locked_paths(&self, batch: i32, pid: u32) {
        let Some((_, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        if entry.locked_paths.is_empty() {
            self.set_status("该进程未记录具体占用路径".into(), true);
            return;
        }
        let joined = entry
            .locked_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let label = if entry.locked_paths.len() > 1 {
            format!(" {} 条占用路径", entry.locked_paths.len())
        } else {
            "占用路径".into()
        };
        self.copy_text(joined, label);
    }

    pub fn open_path_location(self: &Arc<Self>, raw_path: String) {
        let path = PathBuf::from(raw_path.trim());
        if !path.is_absolute() {
            self.set_status("无法定位该占用路径".into(), true);
            return;
        }
        let ctrl = self.clone();
        thread::spawn(move || {
            if let Err(err) = system::open_path_location(&path) {
                ctrl.set_status(format!("无法打开所在目录，{err}"), true);
            }
        });
    }

    pub fn show_process_properties(self: &Arc<Self>, batch: i32, pid: u32) {
        let Some((_, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        let Some(path) = entry.exe_path else {
            self.set_status("未能获取该进程的程序路径".into(), true);
            return;
        };
        let ctrl = self.clone();
        thread::spawn(move || {
            if let Err(err) = system::show_file_properties(&path) {
                ctrl.set_status(format!("无法查看程序属性，{err}"), true);
            }
        });
    }

    pub fn focus_office_window(self: &Arc<Self>, batch: i32, pid: u32) {
        let Some((_, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        let Some(app) = office::app_name(&entry) else {
            return;
        };
        let ctrl = self.clone();
        thread::spawn(move || {
            if office::focus_window(&entry).is_err() {
                ctrl.set_status(
                    format!("无法定位窗口，请手动切换到 {app} 并核对文档路径"),
                    true,
                );
            }
        });
    }

    pub fn toggle_lock_row_expand(&self, is_device: bool, batch: i32, pid: u32) {
        let slot = self.scan_slot(is_device).clone();
        let weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let Some(rows) = slot.lock().unwrap().toggle_expand(batch, pid) else {
                return;
            };
            if is_device {
                let current = ui.get_device_lock_rows();
                sync_model_by(&current, rows, lock_row_eq, |m| ui.set_device_lock_rows(m));
            } else {
                let current = ui.get_file_lock_rows();
                sync_model_by(&current, rows, lock_row_eq, |m| ui.set_file_lock_rows(m));
            }
        });
    }

    pub fn release_entry_by_pid(self: &Arc<Self>, batch: i32, pid: u32, action: ReleaseAction) {
        let snapshot = [&self.device_scan, &self.file_scan]
            .into_iter()
            .find_map(|slot| slot.lock().unwrap().prepare_release(batch, pid, action));
        let Some(ReleaseSnapshot {
            target,
            entry,
            previous_holders,
        }) = snapshot
        else {
            self.set_status("扫描结果已更新，请核对后重试".into(), true);
            return;
        };
        let is_device = matches!(target, LockTarget::Device(_));
        if let LockTarget::Device(dev) = &target
            && !self.state.lock().unwrap().allows_manual_release(dev)
        {
            self.set_status("设备任务正在执行，请稍候".into(), false);
            return;
        }
        let ctrl = self.clone();
        thread::spawn(move || {
            let result = release_checked(&ctrl.engine, &target, &entry, action);
            let released = match result {
                Ok(())
                    if action == ReleaseAction::GracefulClose
                        && office::app_name(&entry).is_some() =>
                {
                    ctrl.set_status(
                        "已请求关闭窗口，请在编辑器中确认是否保存。程序会继续检查占用。".into(),
                        false,
                    );
                    None
                }
                Ok(()) => {
                    ctrl.set_status(format!("已处理 {} (PID {pid})", entry.name), false);
                    previous_holders.map(|previous| (entry, previous))
                }
                Err(UnholdError::NotFound(reason)) => {
                    ctrl.set_status(format!("未执行释放，{reason}"), true);
                    None
                }
                Err(e) => {
                    ctrl.set_status(format!("释放失败，{e}"), true);
                    None
                }
            };
            let request = ctrl
                .scan_slot(is_device)
                .lock()
                .unwrap()
                .after_release(target, released);
            if let Some(req) = request {
                ctrl.scan_with_probe(req, 150, true);
            }
            ctrl.reset_monitor_backoff(false);
        });
    }

    fn scan_slot(&self, device: bool) -> &Arc<Mutex<ScanSlot>> {
        if device {
            &self.device_scan
        } else {
            &self.file_scan
        }
    }

    pub fn request_deep_scan(self: &Arc<Self>, is_device: bool) {
        let req = {
            let mut slot = self.scan_slot(is_device).lock().unwrap();
            if slot.elevated_pending() {
                return;
            }
            let Some(target) = slot.request.as_ref().map(|r| r.target.clone()) else {
                return;
            };
            slot.begin_elevated(target)
        };
        self.set_status("正在请求管理员深度扫描...".into(), false);
        let ctrl = self.clone();
        thread::spawn(move || {
            let result = deep_scan(&req.target);
            if let Ok(mut diag) = ctrl.diagnostics.lock() {
                match &result {
                    Ok(scan) => diag.record_scan_ok(
                        scan.scan_duration_ms,
                        scan.entries.len(),
                        scan.probe_error.as_deref(),
                    ),
                    Err(err) => diag.record_scan_err(err),
                }
            }
            ctrl.apply_scan(req, result, false);
        });
    }

    pub fn copy_diagnostics_report(self: &Arc<Self>) {
        let report = self.build_diagnostics_report();
        match system::copy_to_clipboard(&report) {
            Ok(()) => {
                self.set_status("已复制脱敏诊断报告到剪贴板".into(), false);
            }
            Err(_) => {
                self.show_info_dialog("运行诊断报告（脱敏）", report);
            }
        }
    }

    pub fn build_diagnostics_report(&self) -> String {
        let proc_diag = system::process_diagnostics();
        let scan_pool = scanner_diagnostics();
        let (uptime_s, total_scans, failed_scans, last_ms, max_ms, last_error, events) = {
            let diag = self.diagnostics.lock().unwrap();
            (
                diag.started_at.elapsed().as_secs(),
                diag.total_scans,
                diag.failed_scans,
                diag.last_scan_duration_ms,
                diag.max_scan_duration_ms,
                diag.last_error.clone(),
                diag.events.iter().cloned().collect::<Vec<_>>(),
            )
        };
        let (auto_refresh, interval_ms, idle_ticks) = {
            let st = self.monitor_state.lock().unwrap();
            (
                st.auto_refresh,
                st.next_interval.as_millis() as u64,
                st.consecutive_idle_ticks,
            )
        };
        let (device_count, busy_count) = {
            let st = self.state.lock().unwrap();
            (st.devices.len(), st.busy.len())
        };

        let mut lines = vec![
            format!(
                "unhold v{} ({}/{}) | elevated={} | uptime={}s",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                system::is_elevated(),
                uptime_s
            ),
            format!(
                "refresh: enabled={} interval={}ms idle_ticks={} | devices={} busy={}",
                auto_refresh, interval_ms, idle_ticks, device_count, busy_count
            ),
            format!(
                "process: rss={} handles={} threads={}",
                proc_diag
                    .rss_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "n/a".into()),
                proc_diag
                    .handle_count
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
                proc_diag
                    .thread_count
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
            ),
            format!(
                "scans: total={} failed={} last={}ms max={}ms",
                total_scans, failed_scans, last_ms, max_ms
            ),
            format!(
                "resolver_pool: slots={} active={} retired={}/{} timeouts={} exhausted={}",
                scan_pool.resolver_slots,
                scan_pool.active_workers,
                scan_pool.retired_workers,
                scan_pool.max_retired_workers,
                scan_pool.total_handle_timeouts,
                scan_pool.total_pool_exhausted
            ),
            format!("last_error: {}", last_error.as_deref().unwrap_or("none")),
        ];
        if !events.is_empty() {
            lines.push("recent_events:".into());
            for ev in events {
                lines.push(format!("  {ev}"));
            }
        }
        lines.join("\n")
    }

    fn record_probe(&self, dev: &RemovableDevice, sample: Option<IoProbeSample>) {
        let mut state = self.state.lock().unwrap();
        if !state.devices.iter().any(|d| dev.same_medium(d)) {
            return;
        }
        let key = device_key(dev);
        if let Some(s) = sample {
            state.probes.insert(key, s);
        } else {
            state.probes.remove(&key);
        }
    }

    fn notify_tray(&self, title: &str, body: &str, is_error: bool) {
        if let Ok(guard) = self.tray.lock()
            && let Some(ref handle) = *guard
        {
            handle.notify(title, body, is_error);
        }
    }

    fn push_devices_to_ui(&self) {
        let state = self.state.clone();
        let tray = self.tray.lock().unwrap().clone();
        let weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let (items, tray_items) = {
                let state = state.lock().unwrap();
                (state.items(), state.tray_items())
            };
            if let Some(tray) = tray {
                tray.update_devices(tray_items);
            }
            sync_devices(&ui, items);
        });
    }

    fn find_cached_device(&self, key: &str) -> Option<RemovableDevice> {
        self.state
            .lock()
            .unwrap()
            .devices
            .iter()
            .find(|d| device_key(d) == key)
            .cloned()
    }

    fn apply_scan(&self, req: ScanRequest, result: Result<ScanResult, UnholdError>, silent: bool) {
        let device = matches!(req.target, LockTarget::Device(_));
        let slot = self.scan_slot(device).clone();
        let weak = self.ui_weak.clone();
        let state = self.state.clone();

        // 先在工作线程同步提交 ScanSlot 状态，确保实时监测线程立刻看到新条目与 pending=false，
        // 再通过单调递增的 ui_seq 守护 UI 线程绘制，杜绝异步竞态与乱序覆盖。
        enum UiScanUpdate {
            Error {
                seq: u64,
                msg: String,
            },
            Success {
                seq: u64,
                has_holders: bool,
                summary: String,
                skipped: i32,
                sample: Option<IoProbeSample>,
                probe_error: Option<String>,
            },
        }

        let (update, candidate, follow_up) = {
            let mut guard = slot.lock().unwrap();
            if !guard.current(req.batch) {
                return;
            }
            let update = match result {
                Ok(mut scan) if scan.target == req.target.display_label() => {
                    let sample = scan_sample(&scan);
                    let active_write = scan.has_active_write();
                    let can_release = scan.probe_error.is_none() && !active_write;
                    guard.update_deep_records(&mut scan);
                    let records = guard.deep_records.len();
                    let mut summary = format_ui_scan_summary(&scan, records, active_write);
                    if records > 0 {
                        summary.push_str(&format!(" · {records} 条深度记录待复核"));
                    } else if req.elevated {
                        summary.push_str(" · 深度扫描");
                    }
                    let skipped = scan.inaccessible_process_count.max(records as u32) as i32;
                    let probe_error = scan.probe_error;
                    guard.finish(req.batch, scan.entries, true, can_release);
                    UiScanUpdate::Success {
                        seq: guard.ui_seq,
                        has_holders: !guard.entries.is_empty(),
                        summary,
                        skipped,
                        sample,
                        probe_error,
                    }
                }
                other => {
                    let msg = other
                        .err()
                        .map(|e| format!("扫描失败，{e}"))
                        .unwrap_or_else(|| "扫描目标已变化，请重试".into());
                    guard.finish(req.batch, vec![], false, false);
                    UiScanUpdate::Error {
                        seq: guard.ui_seq,
                        msg,
                    }
                }
            };
            let candidate = if matches!(update, UiScanUpdate::Success { .. }) {
                guard.restart_candidate()
            } else {
                None
            };
            let follow_up = guard.take_follow_up();
            (update, candidate, follow_up)
        };
        let restart_notice = candidate.map(|candidate| {
            let busy = matches!(&req.target, LockTarget::Device(dev)
                if state.lock().unwrap().busy.contains_key(dev.operation_key()));
            let detail = (!busy).then(|| {
                let current = &candidate.current;
                let sup = system::inspect_process_supervisor(current.pid, current.ppid);
                format_respawn_guidance(&candidate.released, current, &sup, candidate.count)
            });
            (candidate, detail)
        });

        if let UiScanUpdate::Success {
            has_holders,
            ref sample,
            ..
        } = update
            && (has_holders || sample.as_ref().is_some_and(IoProbeSample::is_active))
            && let Ok(mut st) = self.monitor_state.lock()
        {
            st.consecutive_idle_ticks = 0;
            st.next_interval = if sample.as_ref().is_some_and(IoProbeSample::is_active) {
                REFRESH_WRITING
            } else {
                REFRESH_OCCUPIED
            };
        }

        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else { return };
            match update {
                UiScanUpdate::Error { seq, msg } => {
                    if req.elevated {
                        let guard = slot.lock().unwrap();
                        if guard.ui_seq != seq
                            || guard.elevated_pending()
                            || !guard.has_same_target(&req.target)
                        {
                            return;
                        }
                        drop(guard);
                        ui.set_toast_is_error(true);
                        ui.set_toast_text(msg.as_str().into());
                        ui.set_toast_visible(true);
                        if !ui.get_dialog_visible() && !msg.contains("已取消") {
                            ui.set_dialog_mode(4);
                            ui.set_dialog_title("无法完成深度扫描".into());
                            ui.set_dialog_detail(msg.into());
                            ui.set_dialog_pending_device_id(SharedString::default());
                            ui.set_dialog_visible(true);
                        }
                        return;
                    }
                    if slot.lock().unwrap().ui_seq != seq {
                        return;
                    }
                    if let LockTarget::Device(dev) = &req.target {
                        let items = {
                            let mut state = state.lock().unwrap();
                            state.probes.remove(&device_key(dev));
                            state.items()
                        };
                        ui.set_selected_device_id(device_key(dev).into());
                        sync_devices(&ui, items);
                        ui.set_device_inaccessible_count(0);
                        ui.set_selected_device_label(dev.display_name.as_str().into());
                        ui.set_show_device_locks(true);
                        let current_rows = ui.get_device_lock_rows();
                        sync_model_by(&current_rows, vec![], lock_row_eq, |m| {
                            ui.set_device_lock_rows(m)
                        });
                        ui.set_device_lock_summary(msg.clone().into());
                    } else {
                        ui.set_file_inaccessible_count(0);
                        ui.set_file_has_scanned(true);
                        let current_rows = ui.get_file_lock_rows();
                        sync_model_by(&current_rows, vec![], lock_row_eq, |m| {
                            ui.set_file_lock_rows(m)
                        });
                        ui.set_file_lock_summary(msg.clone().into());
                    }
                    ui.set_toast_is_error(true);
                    ui.set_toast_text(msg.into());
                    ui.set_toast_visible(true);
                }
                UiScanUpdate::Success {
                    seq,
                    summary,
                    skipped,
                    sample,
                    probe_error,
                    ..
                } => {
                    let (rows, notice) = {
                        let mut guard = slot.lock().unwrap();
                        if guard.ui_seq != seq {
                            return;
                        }
                        let notice = restart_notice.filter(|(candidate, _)| {
                            !ui.get_dialog_visible() && guard.mark_notified(candidate)
                        });
                        (guard.lock_rows(), notice)
                    };
                    if let Some((_, Some(detail))) = notice {
                        ui.set_dialog_mode(4);
                        ui.set_dialog_title("检测到进程疑似自动重启".into());
                        ui.set_dialog_detail(detail.into());
                        ui.set_dialog_pending_device_id(SharedString::default());
                        ui.set_dialog_visible(true);
                    } else if let Some((candidate, None)) = notice {
                        ui.set_toast_is_error(false);
                        ui.set_toast_text(
                            format!(
                                "「{}」疑似自动重启，正在等待释放占用",
                                candidate.current.name
                            )
                            .into(),
                        );
                        ui.set_toast_visible(true);
                    }
                    if let LockTarget::Device(dev) = req.target {
                        let key = device_key(&dev);
                        {
                            let mut state = state.lock().unwrap();
                            if let Some(sample) = sample {
                                state.probes.insert(key.clone(), sample);
                            } else {
                                state.probes.remove(&key);
                            }
                            let items = state.items();
                            drop(state);
                            let key_s = SharedString::from(key);
                            if ui.get_selected_device_id() != key_s {
                                ui.set_selected_device_id(key_s);
                            }
                            sync_devices(&ui, items);
                        }
                        let dev_label = SharedString::from(dev.display_name);
                        if ui.get_selected_device_label() != dev_label {
                            ui.set_selected_device_label(dev_label);
                        }
                        if !ui.get_show_device_locks() {
                            ui.set_show_device_locks(true);
                        }
                        let current_rows = ui.get_device_lock_rows();
                        sync_model_by(&current_rows, rows, lock_row_eq, |m| {
                            ui.set_device_lock_rows(m)
                        });
                        let summary_s = SharedString::from(summary);
                        if ui.get_device_lock_summary() != summary_s {
                            ui.set_device_lock_summary(summary_s);
                        }
                        if ui.get_device_inaccessible_count() != skipped {
                            ui.set_device_inaccessible_count(skipped);
                        }
                    } else {
                        if !ui.get_file_has_scanned() {
                            ui.set_file_has_scanned(true);
                        }
                        let current_rows = ui.get_file_lock_rows();
                        sync_model_by(&current_rows, rows, lock_row_eq, |m| {
                            ui.set_file_lock_rows(m)
                        });
                        let summary_s = SharedString::from(summary);
                        if ui.get_file_lock_summary() != summary_s {
                            ui.set_file_lock_summary(summary_s);
                        }
                        if ui.get_file_inaccessible_count() != skipped {
                            ui.set_file_inaccessible_count(skipped);
                        }
                    }
                    if !silent {
                        ui.set_toast_visible(false);
                        ui.set_toast_is_error(probe_error.is_some());
                        let default_toast = if req.elevated {
                            "深度扫描完成，后续刷新使用当前权限"
                        } else {
                            "扫描完成"
                        };
                        ui.set_toast_text(probe_error.as_deref().unwrap_or(default_toast).into());
                        ui.set_toast_visible(true);
                    }
                }
            }
        });
        if let Some(req) = follow_up {
            self.scan_with_probe(req, 150, true);
        }
    }

    fn show_active_write_dialog(&self, title: &str, detail: String) {
        let title = title.to_string();
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_dialog_mode(0);
                ui.set_dialog_title(SharedString::from(title));
                ui.set_dialog_detail(SharedString::from(detail));
                ui.set_dialog_pending_device_id(SharedString::default());
                ui.set_dialog_visible(true);
            }
        });
    }

    fn show_info_dialog(&self, title: &str, detail: String) {
        let title = title.to_string();
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_dialog_mode(4);
                ui.set_dialog_title(SharedString::from(title));
                ui.set_dialog_detail(SharedString::from(detail));
                ui.set_dialog_pending_device_id(SharedString::default());
                ui.set_dialog_visible(true);
            }
        });
    }

    fn set_status(&self, text: String, is_error: bool) {
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_toast_visible(false);
                ui.set_toast_is_error(is_error);
                ui.set_toast_text(SharedString::from(text));
                ui.set_toast_visible(true);
            }
        });
    }
}

fn deep_scan(target: &LockTarget) -> Result<ScanResult, UnholdError> {
    let name = if cfg!(windows) {
        "unhold-cli.exe"
    } else {
        "unhold-cli"
    };
    let helper = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name));
    let mut command = Command::new(helper);
    command.args(["scan", "--elevate", "--json"]);
    match target {
        LockTarget::Device(d) => command.args(["--device", &d.id]),
        LockTarget::File(p) | LockTarget::Directory(p) => command.arg("--path-only").arg(p),
        LockTarget::Multiple(paths) => {
            command.arg("--path-only");
            for p in paths {
                command.arg(p);
            }
            &mut command
        }
    };
    let output = command
        .output()
        .map_err(|e| UnholdError::System(format!("无法启动扫描助手，{e}")))?;
    if !output.status.success() {
        let error = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).into_owned());
        return Err(UnholdError::System(format!(
            "深度扫描失败（{}）{error}",
            output.status
        )));
    }
    let scan: ScanResult = serde_json::from_slice(&output.stdout)
        .map_err(|e| UnholdError::System(format!("无法解析扫描结果，{e}")))?;
    #[cfg(target_os = "linux")]
    let scan = normalize_linux_ownership(scan, unsafe { libc::geteuid() });
    Ok(scan)
}

#[cfg(any(target_os = "linux", test))]
fn normalize_linux_ownership(mut scan: ScanResult, uid: u32) -> ScanResult {
    for entry in &mut scan.entries {
        entry.is_current_user = entry.linux_uid() == Some(uid);
    }
    scan
}

fn has_possible_writer(scan: &ScanResult) -> bool {
    scan.entries
        .iter()
        .any(|e| matches!(e.access_mode, AccessMode::Write | AccessMode::Unknown))
}

fn scan_sample(scan: &ScanResult) -> Option<IoProbeSample> {
    scan.probe_error.is_none().then_some(IoProbeSample {
        write_bytes_per_sec: scan.device_write_bps,
        in_flight_io: scan.in_flight_io,
        ..Default::default()
    })
}

fn device_to_ui(
    d: &RemovableDevice,
    probe: Option<IoProbeSample>,
    busy_task: Option<(&str, bool)>,
) -> DeviceItem {
    let mounts = d
        .mount_points
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let space = d.space_summary_zh();

    let sample = probe.unwrap_or_default();
    let is_writing = sample.is_active();
    let dirty_suffix = if sample.pending_dirty_bytes >= 1024 * 1024 {
        format!(" · 待落盘 {}", format_bytes(sample.pending_dirty_bytes))
    } else {
        String::new()
    };
    let write_rate_text = if sample.write_bytes_per_sec > 0 {
        format!("{}{dirty_suffix}", format_rate(sample.write_bytes_per_sec))
    } else if sample.in_flight_io > 0 {
        format!("队列 {}{dirty_suffix}", sample.in_flight_io)
    } else {
        String::new()
    };

    DeviceItem {
        id: SharedString::from(device_key(d)),
        probe_known: probe.is_some(),
        display_name: SharedString::from(&d.display_name),
        kind_label: SharedString::from(d.kind.label_zh()),
        file_system: SharedString::from(d.file_system.as_deref().unwrap_or("")),
        mount_summary: SharedString::from(if mounts.is_empty() {
            "未挂载".to_string()
        } else {
            mounts
        }),
        space_summary: SharedString::from(space),
        usage_ratio: d.usage_ratio(),
        show_usage_bar: d.has_usage_ratio(),
        write_rate_text: SharedString::from(write_rate_text),
        is_writing,
        busy: busy_task.is_some(),
        busy_label: SharedString::from(busy_task.map(|(l, _)| l).unwrap_or("弹出中...")),
        cancellable: busy_task.is_some_and(|(_, c)| c),
        can_repair: d.kind != DeviceKind::OpticalDrive,
    }
}

fn format_device_details(dev: &RemovableDevice, probe: Option<IoProbeSample>) -> String {
    let mounts = if dev.mount_points.is_empty() {
        "未挂载".to_string()
    } else {
        dev.mount_points
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let space = if dev.total_bytes == 0 {
        dev.space_summary_zh()
    } else if dev.mount_points.is_empty() {
        format!(
            "总容量 {}（未挂载，无法读取已用空间）",
            format_bytes(dev.total_bytes)
        )
    } else if dev.is_read_only_optical() {
        format!(
            "光盘容量 {}（只读介质，不可写入）",
            format_bytes(dev.total_bytes)
        )
    } else {
        format!(
            "总容量 {} | 已用 {} ({:.0}%) | 可用 {}",
            format_bytes(dev.total_bytes),
            format_bytes(dev.used_bytes()),
            dev.usage_ratio() * 100.0,
            format_bytes(dev.available_bytes.min(dev.total_bytes))
        )
    };
    let io_status = match probe {
        Some(s) if s.write_bytes_per_sec > 0 => format!(
            "正在写入 {}（在途 I/O {}）",
            format_rate(s.write_bytes_per_sec),
            s.in_flight_io
        ),
        Some(s) if s.in_flight_io > 0 => format!("存在在途 I/O（队列 {}）", s.in_flight_io),
        Some(_) => "空闲".to_string(),
        None => "写入状态未知".to_string(),
    };
    let mut lines = vec![
        format!("设备名称：{}", dev.display_name),
        format!("设备类型：{}", dev.kind.label_zh()),
        format!("硬件型号：{}", dev.model.as_deref().unwrap_or("未提供")),
        format!("文件系统：{}", dev.file_system.as_deref().unwrap_or("未知")),
        format!("挂载路径：{mounts}"),
        format!("空间容量：{space}"),
        format!("块设备：{}", dev.block_device.as_deref().unwrap_or("未知")),
        format!(
            "介质标识：{}",
            dev.identity
                .as_deref()
                .unwrap_or("无（不支持持续身份校验）")
        ),
        format!("写入状态：{io_status}"),
        format!(
            "硬件能力：{} · {}",
            if dev.can_power_off {
                "支持安全移除/断电"
            } else {
                "不支持断电"
            },
            if dev.can_eject_media {
                "支持物理弹仓"
            } else {
                "无物理弹仓"
            }
        ),
    ];
    if let Some(s) = probe
        && s.pending_dirty_bytes >= 1024 * 1024
    {
        lines.push(format!(
            "系统待落盘脏页：{}",
            format_bytes(s.pending_dirty_bytes)
        ));
    }
    lines.join("\n")
}

fn format_ui_scan_summary(scan: &ScanResult, records: usize, active_write: bool) -> String {
    let holders = if !scan.entries.is_empty() {
        format!("{} 个进程占用", scan.entries.len())
    } else if records > 0 {
        "当前权限下未确认占用".into()
    } else if scan.inaccessible_process_count > 0 {
        "在可访问的进程中未发现占用".into()
    } else {
        "未发现占用进程".into()
    };
    if let Some(reason) = &scan.probe_error {
        if scan.entries.is_empty() {
            return format!("写入状态未知 · {reason}");
        }
        format!("{holders} · 写入状态未知 · {reason}")
    } else if scan.device_write_bps > 0 {
        format!(
            "{holders} · 正在写入 {}",
            format_rate(scan.device_write_bps)
        )
    } else if scan.in_flight_io > 0 {
        format!("{holders} · 在途 I/O {}", scan.in_flight_io)
    } else if active_write {
        format!("{holders} · 检测到进程写入")
    } else if let Some(app) = office_holder(scan) {
        format!("{holders} · 请在 {app} 中保存并关闭相关文档")
    } else {
        holders
    }
}

fn short_access_label(mode: AccessMode) -> &'static str {
    match mode {
        AccessMode::WorkingDir => "目录停留",
        AccessMode::ReadOnly => "只读",
        AccessMode::MemoryMapped => "内存映射",
        AccessMode::Write => "写入",
        AccessMode::Unknown => "权限未知",
    }
}

fn short_risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "安全",
        RiskLevel::Caution => "谨慎",
        RiskLevel::ActiveWrite => "写入中",
    }
}

fn scan_to_lock_rows(
    entries: &[LockEntry],
    batch: i32,
    entry_batches: &HashMap<HolderKey, i32>,
    can_release: bool,
    expanded_keys: &HashSet<(u32, Option<u64>)>,
) -> Vec<LockRow> {
    build_process_tree(entries)
        .into_iter()
        .map(|row| {
            let e = row.entry;
            let office_app = office::app_name(e);
            let risk = if office_app.is_some() {
                e.risk.max(RiskLevel::Caution)
            } else {
                e.risk
            };
            let risk_level = match risk {
                RiskLevel::Safe => 0,
                RiskLevel::Caution => 1,
                RiskLevel::ActiveWrite => 2,
            };
            let rate_text = if e.write_bytes_per_sec > 0 {
                format_rate(e.write_bytes_per_sec)
            } else {
                String::new()
            };
            let paths: Vec<SharedString> = e
                .locked_paths
                .iter()
                .map(|p| SharedString::from(p.display().to_string()))
                .collect();
            let document = office_app.and_then(|_| {
                e.locked_paths
                    .iter()
                    .enumerate()
                    .find_map(|(i, p)| office::document_name(p).map(|name| (i, name)))
            });
            let sample = paths
                .get(document.map_or(0, |(i, _)| i))
                .cloned()
                .unwrap_or_default();
            let locked_path_count = paths.len() as i32;
            let expanded = expanded_keys.contains(&(e.pid, e.started_at));

            LockRow {
                pid: e.pid as i32,
                batch,
                process_batch: entry_batches
                    .get(&(e.pid, e.started_at))
                    .copied()
                    .unwrap_or(batch),
                has_exe_path: e.exe_path.as_ref().is_some_and(|path| path.is_absolute()),
                can_release: can_release
                    && e.access_mode != AccessMode::Unknown
                    && e.started_at.is_some(),
                ppid_text: SharedString::from(
                    e.ppid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                ),
                depth: row.depth as i32,
                name: SharedString::from(&e.name),
                access_label: SharedString::from(short_access_label(e.access_mode)),
                risk_level,
                risk_label: SharedString::from(short_risk_label(risk)),
                write_rate_text: SharedString::from(rate_text),
                sample_path: sample,
                locked_paths: ModelRc::from(Rc::new(VecModel::from(paths))),
                locked_path_count,
                locked_paths_truncated: e.locked_paths_truncated,
                expanded,
                is_explorer: is_explorer_process(&e.name),
                office_app: office_app.unwrap_or_default().into(),
                document_name: document.map_or("", |(_, name)| name).into(),
                can_focus: office_app.is_some() && e.started_at.is_some() && !e.is_system_critical,
                is_critical: e.is_system_critical
                    || (!cfg!(windows) && is_explorer_process(&e.name)),
                has_handles: cfg!(windows)
                    && e.access_mode == AccessMode::ReadOnly
                    && !e.raw_handles.is_empty(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn device(id: &str) -> RemovableDevice {
        RemovableDevice {
            id: id.into(),
            display_name: id.into(),
            block_device: Some("disk1".into()),
            file_system: Some("exFAT".into()),
            model: Some("Kingston USB".into()),
            identity: Some("first".into()),
            mount_points: vec![PathBuf::from(r"E:\")],
            kind: DeviceKind::UsbFlash,
            total_bytes: 200,
            available_bytes: 100,
            is_read_only: false,
            can_eject_media: false,
            can_power_off: true,
        }
    }

    #[test]
    fn optical_and_unmounted_drives_display_accurate_capacity_without_false_full_bar() {
        let mut cd = device("D:");
        cd.kind = DeviceKind::OpticalDrive;
        cd.file_system = Some("CDFS".into());
        cd.total_bytes = 4 * 1024 * 1024 * 1024;
        cd.available_bytes = 0;
        cd.is_read_only = true;
        cd.can_eject_media = true;
        cd.can_power_off = false;
        let ui_cd = device_to_ui(&cd, None, None);
        assert_eq!(ui_cd.space_summary.as_str(), "光盘容量 4.0 GB（只读）");
        assert!(!ui_cd.show_usage_bar);
        assert_eq!(ui_cd.usage_ratio, 0.0);
        assert!(format_device_details(&cd, None).contains("光盘容量 4.0 GB（只读介质"));

        // 空光驱（无光盘）
        cd.total_bytes = 0;
        cd.is_read_only = false;
        let ui_empty = device_to_ui(&cd, None, None);
        assert_eq!(ui_empty.space_summary.as_str(), "无光盘或未就绪");
        assert!(!ui_empty.show_usage_bar);

        // 未挂载但已知物理容量的设备不能误报为 100% 已用
        let mut unmounted = device("sdb");
        unmounted.mount_points.clear();
        unmounted.total_bytes = 32 * 1024 * 1024 * 1024;
        unmounted.available_bytes = 0;
        assert_eq!(unmounted.used_bytes(), 0);
        assert_eq!(unmounted.space_summary_zh(), "未挂载 · 总容量 32.0 GB");
        assert!(!device_to_ui(&unmounted, None, None).show_usage_bar);
    }

    #[test]
    fn device_details_format_includes_filesystem_model_and_space() {
        let dev = device("E:");
        let text = format_device_details(&dev, Some(IoProbeSample::default()));
        assert!(text.contains("文件系统：exFAT"));
        assert!(text.contains("硬件型号：Kingston USB"));
        assert!(text.contains("写入状态：空闲"));
        assert_eq!(device_to_ui(&dev, None, None).file_system.as_str(), "exFAT");
    }

    #[test]
    fn rescan_keeps_paths_even_after_a_failed_multi_scan() {
        let mut slot = ScanSlot::default();
        let paths = vec![PathBuf::from("a/report.txt"), PathBuf::from("b/report.txt")];
        let req = slot.begin(LockTarget::from_paths(paths.clone()));
        slot.finish(req.batch, vec![], false, false);
        let target = slot.multi_target().unwrap().clone();
        assert_eq!(slot.begin(target).target.root_paths(), paths);
        slot.begin(LockTarget::from_path("single.txt"));
        assert!(slot.multi_target().is_none());
    }

    #[test]
    fn multi_path_target_deduplicates_and_formats_display_label() {
        let dir = PathBuf::from("work");
        let target = LockTarget::from_paths(vec![
            dir.join("report.docx"),
            dir.join("report.docx"),
            dir.join("slides.pptx"),
        ]);
        assert!(matches!(target, LockTarget::Multiple(ref ps) if ps.len() == 2));
        assert_eq!(target.display_label(), "report.docx 等 2 个目标");
        assert_eq!(target.root_paths().len(), 2);
    }
    #[test]
    fn summary_distinguishes_inaccessible_processes_pending_io_and_unknown_activity() {
        let mut scan = ScanResult {
            target: "E:".into(),
            probe_error: None,
            entries: vec![],
            device_write_bps: 0,
            in_flight_io: 1,
            inaccessible_process_count: 2,
            inaccessible_pids: vec![],
            scan_duration_ms: 0,
        };
        assert_eq!(
            format_ui_scan_summary(&scan, 0, scan.has_active_write()),
            "在可访问的进程中未发现占用 · 在途 I/O 1"
        );
        scan.probe_error = Some("计数器不可用".into());
        assert_eq!(
            format_ui_scan_summary(&scan, 0, scan.has_active_write()),
            "写入状态未知 · 计数器不可用"
        );
        scan.probe_error = Some("扫描不完整，2 个磁盘句柄查询超时".into());
        assert_eq!(
            format_ui_scan_summary(&scan, 0, scan.has_active_write()),
            "写入状态未知 · 扫描不完整，2 个磁盘句柄查询超时"
        );
    }

    #[test]
    fn concurrent_partitions_share_one_operation() {
        let state = Arc::new(Mutex::new(DeviceState::default()));
        let start = Arc::new(std::sync::Barrier::new(2));
        let tasks = ["E:", "F:"].map(|id| {
            let state = state.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                state.lock().unwrap().reserve(&device(id), "修复中")
            })
        });
        assert_eq!(
            tasks
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|ok| *ok)
                .count(),
            1
        );
    }

    #[test]
    fn batch_counts_physical_devices_and_reports_busy_ones() {
        let mut other = device("G:");
        other.block_device = Some("disk2".into());
        let mut state = DeviceState {
            devices: vec![device("E:"), device("F:"), other.clone()],
            ..Default::default()
        };
        assert!(state.reserve(&other, "修复中"));
        let (targets, skipped) = state.reserve_batch();
        assert_eq!(targets.len(), 1);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("G:"));
        let (targets, skipped) = state.reserve_batch();
        assert!(targets.is_empty());
        assert_eq!(skipped.len(), 2);
    }

    #[test]
    fn old_results_cannot_overwrite_new_target_or_reopen_panel() {
        let mut slot = ScanSlot::default();
        let old = slot.begin(LockTarget::Device(device("E:")));
        let current = slot.begin(LockTarget::Device(device("F:")));
        assert!(slot.refresh().is_none());
        assert!(slot.finish(current.batch, vec![], true, true));
        assert!(!slot.finish(old.batch, vec![], true, true));
        let auto = slot.refresh().unwrap();
        slot = ScanSlot::default();
        assert!(!slot.finish(auto.batch, vec![], true, true));
    }

    fn scan_result(entries: Vec<LockEntry>, inaccessible_pids: Vec<u32>) -> ScanResult {
        ScanResult {
            target: "E:".into(),
            entries,
            probe_error: None,
            device_write_bps: 0,
            in_flight_io: 0,
            inaccessible_process_count: inaccessible_pids.len() as u32,
            inaccessible_pids,
            scan_duration_ms: 5,
        }
    }

    #[test]
    fn manual_refresh_preserves_pending_deep_scan_until_target_changes() {
        let mut slot = ScanSlot::default();
        let target = LockTarget::Device(device("E:"));
        let deep = slot.begin_elevated(target.clone());
        assert!(slot.begin_manual_scan(target).is_none());
        assert!(slot.current(deep.batch));
        let next = slot
            .begin_manual_scan(LockTarget::Device(device("F:")))
            .unwrap();
        assert!(!slot.finish(deep.batch, vec![reader()], true, true));
        assert!(slot.current(next.batch));
    }

    #[test]
    fn deep_scan_summary_keeps_write_warning_for_read_only_records() {
        let mut slot = ScanSlot::default();
        slot.begin_elevated(LockTarget::Device(device("E:")));
        let mut scan = scan_result(
            vec![LockEntry {
                is_current_user: false,
                risk: RiskLevel::ActiveWrite,
                ..reader()
            }],
            vec![],
        );
        let active_write = scan.has_active_write();
        slot.update_deep_records(&mut scan);
        assert!(scan.entries.is_empty());
        assert_eq!(
            format_ui_scan_summary(&scan, slot.deep_records.len(), active_write),
            "当前权限下未确认占用 · 检测到进程写入"
        );
    }

    #[test]
    fn deep_scan_keeps_inaccessible_records_read_only_while_live_holders_change() {
        let mut slot = ScanSlot::default();
        let target = LockTarget::Device(device("E:"));
        let first = slot.begin(target.clone());
        slot.update_deep_records(&mut scan_result(vec![], vec![18, 19]));
        slot.finish(first.batch, vec![], true, true);
        let deep = slot.begin_elevated(target.clone());
        assert!(slot.refresh().is_none());
        let own = LockEntry {
            user: Some("uid:1000".into()),
            is_current_user: false,
            ..reader()
        };
        let system = LockEntry {
            pid: 18,
            user: Some("uid:0".into()),
            ..reader()
        };
        let protected = LockEntry {
            pid: 19,
            ..own.clone()
        };
        let mut scan =
            normalize_linux_ownership(scan_result(vec![own, system, protected], vec![]), 1000);
        slot.update_deep_records(&mut scan);
        assert_eq!(scan.entries.len(), 1);
        assert!(scan.entries[0].is_current_user);
        slot.finish(deep.batch, scan.entries, true, true);
        let snapshot = slot
            .prepare_release(deep.batch, 17, ReleaseAction::GracefulClose)
            .unwrap();
        assert!(snapshot.previous_holders.unwrap().contains(&(19, Some(1))));
        assert!(
            slot.prepare_release(deep.batch, 18, ReleaseAction::ForceTerminate)
                .is_none()
        );
        assert!(
            slot.prepare_release(deep.batch, 19, ReleaseAction::CloseHandleOnly)
                .is_none()
        );
        assert_eq!(slot.lock_rows().len(), 3);

        let auto = slot.refresh().unwrap();
        assert!(!auto.elevated);
        let mut scan = scan_result(
            vec![LockEntry {
                pid: 20,
                ..reader()
            }],
            vec![18, 99],
        );
        slot.update_deep_records(&mut scan);
        slot.finish(auto.batch, scan.entries, true, true);
        let rows = slot.lock_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].pid, 20);
        assert!(rows[0].can_release);
        assert_eq!(rows[1].pid, 18);
        assert!(!rows[1].can_release);
        assert_eq!(rows[1].risk_label, "待复核");
        assert!(slot.toggle_expand(auto.batch, 18).is_some());
        assert!(slot.lookup(deep.batch, 17).is_none());

        let cancelled = slot.begin_elevated(target);
        slot.finish(cancelled.batch, vec![], false, false);
        assert_eq!(slot.lock_rows().len(), 2);
        let auto = slot.refresh().unwrap();
        let mut scan = scan_result(
            vec![LockEntry {
                pid: 18,
                started_at: Some(2),
                ..reader()
            }],
            vec![99],
        );
        slot.update_deep_records(&mut scan);
        slot.finish(auto.batch, scan.entries, true, true);
        assert!(slot.deep_records.is_empty());
        assert_eq!(slot.lock_rows().len(), 1);
        assert!(
            slot.prepare_release(deep.batch, 18, ReleaseAction::ForceTerminate)
                .is_none()
        );
    }

    #[test]
    fn delayed_restart_survives_empty_scans_and_is_announced_once() {
        let mut slot = ScanSlot::default();
        let target = LockTarget::Device(device("E:"));
        let first = slot.begin(target.clone());
        slot.finish(first.batch, vec![reader()], true, true);
        let previous = HashSet::from([(17, Some(1))]);
        let pending = slot.refresh().unwrap();
        assert!(
            slot.after_release(target.clone(), Some((reader(), previous.clone())))
                .is_none()
        );
        assert!(slot.refresh_after_pending);
        slot.finish(pending.batch, vec![reader()], true, true);
        assert!(slot.restart_candidate().is_none());
        let empty = slot.take_follow_up().unwrap();
        assert!(!slot.refresh_after_pending);
        slot.finish(empty.batch, vec![], true, true);
        assert!(slot.take_follow_up().is_none());
        assert!(slot.restart_candidate().is_none());

        let new = LockEntry {
            pid: 18,
            started_at: Some(2),
            ..reader()
        };
        let next = slot.refresh().unwrap();
        slot.finish(next.batch, vec![new.clone()], true, true);
        let candidate = slot.restart_candidate().unwrap();
        assert_eq!(candidate.current.pid, 18);
        assert!(slot.restart_candidate().is_some());
        assert!(slot.mark_notified(&candidate));
        assert!(slot.restart_candidate().is_none());
        let next = slot
            .after_release(target.clone(), Some((new, HashSet::from([(18, Some(2))]))))
            .unwrap();
        slot.finish(
            next.batch,
            vec![LockEntry {
                pid: 19,
                started_at: Some(3),
                ..reader()
            }],
            true,
            true,
        );
        assert_eq!(slot.restart_candidate().unwrap().count, 2);
        slot.recent_releases[0].at -= RESPAWN_WINDOW + Duration::from_secs(1);
        assert_eq!(slot.restart_candidate().unwrap().count, 1);
        slot.recent_releases[0].at -= RESPAWN_WINDOW + Duration::from_secs(1);
        assert!(slot.restart_candidate().is_none());
        slot.after_release(target.clone(), Some((reader(), previous.clone())));
        slot.begin_refresh_keep_visible(LockTarget::Device(device("F:")));
        assert!(slot.recent_releases.is_empty());
        assert!(
            slot.after_release(target, Some((reader(), previous)))
                .is_none()
        );
        assert!(slot.recent_releases.is_empty());
    }

    #[test]
    fn same_display_label_never_transfers_actions_between_targets() {
        let original = device("E:");
        let mut replacement = original.clone();
        replacement.identity = Some("replacement".into());
        for (a, b) in [
            (
                LockTarget::Device(original),
                LockTarget::Device(replacement),
            ),
            (
                LockTarget::File("doc".into()),
                LockTarget::Directory("doc".into()),
            ),
            (
                LockTarget::Multiple(vec!["a/report.txt".into(), "a/plan".into()]),
                LockTarget::Multiple(vec!["b/report.txt".into(), "b/plan".into()]),
            ),
        ] {
            assert_eq!(a.display_label(), b.display_label());
            let mut slot = ScanSlot::default();
            let first = slot.begin(a);
            slot.finish(first.batch, vec![reader()], true, true);
            slot.toggle_expand(first.batch, 17).unwrap();
            assert!(slot.refresh_target(b.clone()).is_none());
            let next = slot.begin_refresh_keep_visible(b);
            assert!(slot.expanded_keys.is_empty());
            assert!(slot.lookup(first.batch, 17).is_none());
            slot.finish(next.batch, vec![reader()], true, true);
            assert!(slot.lookup(first.batch, 17).is_none());
        }
    }

    #[test]
    fn lock_row_expand_persists_across_refresh_and_clears_when_gone() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut entry = reader();
        entry.locked_paths = vec![PathBuf::from(r"E:\a.docx"), PathBuf::from(r"E:\b.png")];
        entry.locked_paths_truncated = true;
        slot.finish(first.batch, vec![entry.clone()], true, true);

        let rows = slot.toggle_expand(first.batch, 17).unwrap();
        assert!(rows[0].expanded);
        assert_eq!(rows[0].locked_path_count, 2);
        assert!(rows[0].locked_paths_truncated);

        // 同一进程在自动刷新后保持展开状态
        let refresh = slot.refresh().unwrap();
        slot.finish(refresh.batch, vec![entry.clone()], true, true);
        let refreshed_rows = slot.lock_rows();
        assert!(refreshed_rows[0].expanded);

        // 进程消失后自动清理展开记录
        let refresh2 = slot.refresh().unwrap();
        slot.finish(refresh2.batch, vec![], true, true);
        assert!(slot.expanded_keys.is_empty());
    }

    #[test]
    fn lock_row_eq_compares_nested_paths_by_content() {
        let mut entry = reader();
        entry.locked_paths = vec![PathBuf::from(r"E:\a.txt"), PathBuf::from(r"E:\b.txt")];
        let expanded = HashSet::new();
        let row_a = scan_to_lock_rows(
            std::slice::from_ref(&entry),
            1,
            &HashMap::new(),
            true,
            &expanded,
        )
        .remove(0);
        let row_b = scan_to_lock_rows(
            std::slice::from_ref(&entry),
            1,
            &HashMap::new(),
            true,
            &expanded,
        )
        .remove(0);
        assert!(lock_row_eq(&row_a, &row_b));

        entry.locked_paths.push(PathBuf::from(r"E:\c.txt"));
        let row_c = scan_to_lock_rows(
            std::slice::from_ref(&entry),
            1,
            &HashMap::new(),
            true,
            &expanded,
        )
        .remove(0);
        assert!(!lock_row_eq(&row_a, &row_c));
    }

    #[test]
    fn eject_diagnosis_classifies_busy_inaccessible_and_permission_errors() {
        let dev = device("E:");
        let busy_scan = ScanResult {
            target: "E:".into(),
            probe_error: None,
            entries: vec![reader()],
            device_write_bps: 0,
            in_flight_io: 0,
            inaccessible_process_count: 0,
            inaccessible_pids: vec![],
            scan_duration_ms: 10,
        };
        let diag = build_eject_diagnosis(
            &dev,
            &UnholdError::Busy {
                message: "卷正在使用".into(),
                scan: Some(Box::new(busy_scan)),
            },
        );
        assert!(diag.reason.contains("1 个程序占用"));
        assert!(diag.report.contains("PID 17"));
        assert!(!diag.report.contains("reader"));

        let inaccessible_scan = ScanResult {
            target: "E:".into(),
            probe_error: None,
            entries: vec![],
            device_write_bps: 0,
            in_flight_io: 0,
            inaccessible_process_count: 3,
            inaccessible_pids: vec![],
            scan_duration_ms: 10,
        };
        let diag2 = build_eject_diagnosis(
            &dev,
            &UnholdError::Busy {
                message: "卷被锁".into(),
                scan: Some(Box::new(inaccessible_scan)),
            },
        );
        assert!(diag2.reason.contains("3 个无权访问"));
        assert!(diag2.suggestion.contains("提权深度扫描"));

        let diag3 = build_eject_diagnosis(&dev, &UnholdError::PermissionDenied("拒绝访问".into()));
        assert!(diag3.reason.contains("权限不足"));
    }

    #[test]
    fn adaptive_refresh_backs_off_when_idle_and_resets_on_activity() {
        let mut idle = 0;
        assert_eq!(
            compute_refresh_interval(true, false, false, &mut idle),
            REFRESH_WRITING
        );
        assert_eq!(idle, 0);
        assert_eq!(
            compute_refresh_interval(false, true, true, &mut idle),
            REFRESH_OCCUPIED
        );
        assert_eq!(idle, 0);
        // 占用面板展开且空闲时采用更短间隔，确保新占用进程更快自动浮现
        for _ in 0..3 {
            assert_eq!(
                compute_refresh_interval(false, false, true, &mut idle),
                REFRESH_LOCKS_IDLE_SHORT
            );
        }
        assert_eq!(
            compute_refresh_interval(false, false, true, &mut idle),
            REFRESH_LOCKS_IDLE_LONG
        );

        idle = 0;
        for _ in 0..3 {
            assert_eq!(
                compute_refresh_interval(false, false, false, &mut idle),
                REFRESH_IDLE_SHORT
            );
        }
        assert_eq!(
            compute_refresh_interval(false, false, false, &mut idle),
            REFRESH_IDLE_LONG
        );
        assert_eq!(
            compute_refresh_interval(true, false, false, &mut idle),
            REFRESH_WRITING
        );
        assert_eq!(idle, 0);
    }

    #[test]
    fn automatic_wait_requires_one_identifiable_volume_on_the_original_disk() {
        let dev = device("E:");
        let sibling = device("F:");
        let mut other = device("G:");
        other.block_device = Some("disk2".into());
        other.display_name.clone_from(&sibling.display_name);
        let mut state = DeviceState {
            devices: vec![dev.clone(), other, sibling.clone()],
            ..Default::default()
        };
        let mut scan = scan_result(vec![], vec![]);
        assert!(state.wait_volume(&dev, &scan).unwrap().same_medium(&dev));
        scan.target.clone_from(&sibling.display_name);
        assert!(
            state
                .wait_volume(&dev, &scan)
                .unwrap()
                .same_medium(&sibling)
        );
        scan.probe_error = Some("采样不完整".into());
        assert!(state.wait_volume(&dev, &scan).is_none());
        scan.probe_error = None;
        state.devices[1].block_device.clone_from(&dev.block_device);
        assert!(state.wait_volume(&dev, &scan).is_none());
        state.devices.remove(1);
        state.devices[1].identity = None;
        assert!(state.wait_volume(&dev, &scan).is_none());
        state.devices[1] = sibling;
        state.devices[0].identity = Some("replacement".into());
        assert!(state.wait_volume(&dev, &scan).is_none());
    }

    #[test]
    fn write_wait_flushes_and_restarts_idle_confirmation_on_new_io() {
        let mut wait = EjectWait::new(true);
        let now = Instant::now();
        let mut scan = scan_result(vec![], vec![]);
        scan.device_write_bps = 4096;
        assert_eq!(wait.observe(&scan, true, now), WaitStep::Writing);
        scan.device_write_bps = 0;
        assert_eq!(wait.observe(&scan, true, now), WaitStep::Flush);
        assert_eq!(wait.observe(&scan, true, now), WaitStep::ConfirmIdle);
        scan.in_flight_io = 1;
        assert_eq!(wait.observe(&scan, true, now), WaitStep::Writing);
        scan.in_flight_io = 0;
        assert_eq!(wait.observe(&scan, true, now), WaitStep::Flush);
        assert_eq!(wait.observe(&scan, true, now), WaitStep::ConfirmIdle);
        assert_eq!(wait.observe(&scan, true, now), WaitStep::Ready);
    }

    #[test]
    fn idle_writer_or_unknown_holder_does_not_authorize_automatic_release_after_io() {
        for mode in [AccessMode::Write, AccessMode::Unknown] {
            let mut wait = EjectWait::new(true);
            let now = Instant::now();
            let mut scan = scan_result(vec![reader()], vec![]);
            scan.entries[0].access_mode = mode;
            assert_eq!(wait.observe(&scan, true, now), WaitStep::Flush);
            assert_eq!(wait.observe(&scan, true, now), WaitStep::ConfirmIdle);
            assert_eq!(wait.observe(&scan, true, now), WaitStep::Holders(30));
            scan.entries.clear();
            assert_eq!(wait.observe(&scan, true, now), WaitStep::Ready);
        }
    }

    #[test]
    fn office_wait_survives_long_edits_and_brief_disappearance_during_save() {
        let mut doc = reader();
        doc.name = "wps".into();
        let mut scan = scan_result(vec![doc.clone()], vec![]);
        let now = Instant::now();
        let later = now + HOLDER_WAIT_LIMIT + Duration::from_secs(5);
        let mut wait = EjectWait::new(false);
        assert_eq!(wait.observe(&scan, false, now), WaitStep::Office("WPS"));
        scan.entries[0].pid += 1;
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Office("WPS"));
        scan.entries.clear();
        assert_eq!(wait.observe(&scan, false, later), WaitStep::ConfirmIdle);
        scan.entries.push(doc);
        scan.device_write_bps = 64;
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Writing);
        scan.device_write_bps = 0;
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Flush);
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Office("WPS"));
        scan.entries.clear();
        assert_eq!(wait.observe(&scan, false, later), WaitStep::ConfirmIdle);
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Ready);
    }

    #[test]
    fn text_editor_waits_for_the_file_without_waiting_for_the_app_to_exit() {
        let mut entry = reader();
        entry.name = "deepin-editor".into();
        entry.locked_paths = vec!["/disk/.笔记.txt.swp".into(), "/disk/笔记.txt".into()];
        let mut scan = scan_result(vec![entry], vec![]);
        let rows = scan_to_lock_rows(&scan.entries, 1, &HashMap::new(), true, &HashSet::new());
        assert_eq!(rows[0].office_app, "文本编辑器");
        assert_eq!(rows[0].document_name, "笔记.txt");
        assert_eq!(rows[0].sample_path, "/disk/笔记.txt");
        assert!(rows[0].can_focus);
        assert_eq!(rows[0].risk_level, 1);

        let mut wait = EjectWait::new(false);
        let now = Instant::now();
        assert_eq!(
            wait.observe(&scan, true, now),
            WaitStep::Office("文本编辑器")
        );
        scan.entries.clear();
        assert_eq!(wait.observe(&scan, false, now), WaitStep::ConfirmIdle);
        assert_eq!(wait.observe(&scan, false, now), WaitStep::Ready);
        assert_eq!(
            EjectWait::new(false).observe(&scan, true, now),
            WaitStep::Ready
        );
    }

    #[test]
    fn office_row_prioritizes_documents_and_keeps_focus_separate_from_exit() {
        let mut doc = reader();
        doc.name = "wps.exe".into();
        doc.access_mode = AccessMode::Unknown;
        doc.locked_paths = vec!["/disk/~$材料.docx".into(), "/disk/材料.docx".into()];
        let mut scan = scan_result(vec![doc], vec![]);
        let rows = scan_to_lock_rows(&scan.entries, 1, &HashMap::new(), false, &HashSet::new());
        assert_eq!(rows[0].office_app, "WPS");
        assert_eq!(rows[0].document_name, "材料.docx");
        assert_eq!(rows[0].sample_path, "/disk/材料.docx");
        assert!(rows[0].can_focus);
        assert!(!rows[0].can_release);
        assert!(format_ui_scan_summary(&scan, 0, false).contains("保存并关闭"));
        let err = UnholdError::Busy {
            message: "等待超时".into(),
            scan: Some(Box::new(scan.clone())),
        };
        let diag = build_eject_diagnosis(&device("E:"), &err);
        assert!(diag.reason.contains("WPS"));
        assert!(!diag.report.contains("材料"));
        assert!(!diag.report.contains("WPS"));
        scan.entries[0].started_at = None;
        let rows = scan_to_lock_rows(&scan.entries, 1, &HashMap::new(), true, &HashSet::new());
        assert!(!rows[0].can_focus);
    }

    #[test]
    fn remaining_holders_get_one_bounded_wait_even_when_pid_changes() {
        let now = Instant::now();
        let mut scan = scan_result(vec![reader()], vec![]);
        let mut wait = EjectWait::new(false);
        assert_eq!(wait.observe(&scan, false, now), WaitStep::Holders(30));
        scan.entries[0].pid += 1;
        assert_eq!(
            wait.observe(&scan, false, now + Duration::from_secs(28)),
            WaitStep::Holders(2)
        );
        assert_eq!(
            wait.observe(&scan, false, now + HOLDER_WAIT_LIMIT),
            WaitStep::TimedOut
        );
    }

    #[test]
    fn saving_during_holder_wait_starts_a_clean_write_wait() {
        let mut wait = EjectWait::new(false);
        let now = Instant::now();
        let mut scan = scan_result(vec![reader()], vec![]);
        assert_eq!(wait.observe(&scan, false, now), WaitStep::Holders(30));
        scan.device_write_bps = 64;
        assert_eq!(wait.observe(&scan, false, now), WaitStep::Writing);
        scan.device_write_bps = 0;
        let later = now + HOLDER_WAIT_LIMIT;
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Flush);
        assert_eq!(wait.observe(&scan, false, later), WaitStep::ConfirmIdle);
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Holders(30));
        scan.entries.clear();
        assert_eq!(wait.observe(&scan, false, later), WaitStep::Ready);
    }

    #[test]
    fn tray_only_offers_cancel_while_waiting_and_keeps_other_disks_available() {
        let dev = device("E:");
        let sibling = device("F:");
        let mut other = device("G:");
        other.block_device = Some("disk2".into());
        let mut state = DeviceState {
            devices: vec![dev.clone(), sibling.clone(), other.clone()],
            ..Default::default()
        };
        assert!(state.reserve(&dev, "弹出中"));
        assert!(state.tray_items()[0].command.is_none());
        assert!(!state.allows_manual_release(&sibling));
        assert!(state.allows_manual_release(&other));
        let flag = state.enable_cancel(&dev, "等待写入");
        assert!(state.allows_manual_release(&sibling));
        let items = state.tray_items();
        assert_eq!(
            items[0].command,
            Some(TrayCommand::CancelEject(device_key(&dev)))
        );
        assert_eq!(
            items[1].command,
            Some(TrayCommand::CancelEject(device_key(&sibling)))
        );
        assert_eq!(
            items[2].command,
            Some(TrayCommand::EjectDevice(device_key(&other)))
        );
        assert!(state.cancel_task_by_key(&device_key(&sibling)).is_some());
        assert!(flag.load(Ordering::Relaxed));
        assert!(!state.allows_manual_release(&sibling));
        assert!(state.tray_items()[0].command.is_none());
        assert!(!state.begin_final_eject(&dev));
    }

    #[test]
    fn busy_wait_task_supports_cancellation_and_label_updates() {
        let mut state = DeviceState::default();
        let dev = device("E:");
        let key = device_key(&dev);
        state.devices.push(dev.clone());
        assert!(state.reserve(&dev, "落盘中..."));
        assert!(!state.items()[0].cancellable);

        let flag = state.enable_cancel(&dev, "等待落盘 0s");
        assert!(!flag.load(Ordering::Relaxed));
        assert!(state.items()[0].cancellable);

        state.update_busy_label(&dev, "等待落盘 5s · 12.0 MB/s".into());
        assert_eq!(
            state.items()[0].busy_label.as_str(),
            "等待落盘 5s · 12.0 MB/s"
        );

        assert_eq!(state.cancel_task_by_key(&key), Some("E:".into()));
        assert!(flag.load(Ordering::Relaxed));
        assert_eq!(state.items()[0].busy_label.as_str(), "正在取消...");
        assert!(!state.begin_final_eject(&dev));
        assert!(!state.items()[0].cancellable);
    }

    #[test]
    fn final_eject_rejects_late_cancel() {
        let dev = device("E:");
        let mut state = DeviceState {
            devices: vec![dev.clone()],
            ..Default::default()
        };
        assert!(state.reserve(&dev, "落盘中..."));
        let flag = state.enable_cancel(&dev, "等待落盘");
        assert!(state.begin_final_eject(&dev));
        assert!(!state.items()[0].cancellable);
        assert!(state.cancel_task_by_key(&device_key(&dev)).is_none());
        assert!(!flag.load(Ordering::Relaxed));
        assert_eq!(state.items()[0].busy_label.as_str(), "正在弹出...");
    }

    #[test]
    fn sync_model_preserves_instance_when_rows_change_appear_or_disappear() {
        let mut model: ModelRc<i32> = ModelRc::from(Rc::new(VecModel::from(vec![1, 2, 3])));
        let mut replaced = 0usize;
        let current = model.clone();
        sync_model(&current, vec![1, 2, 3], |m| {
            replaced += 1;
            model = m;
        });
        assert_eq!(replaced, 0);

        let current = model.clone();
        sync_model(&current, vec![1, 20, 3], |m| {
            replaced += 1;
            model = m;
        });
        assert_eq!(replaced, 0);
        assert_eq!(model.row_data(1), Some(20));

        let current = model.clone();
        sync_model(&current, vec![1, 20], |m| {
            replaced += 1;
            model = m;
        });
        assert_eq!(replaced, 0);
        assert_eq!(model.row_count(), 2);
        sync_model(&model, vec![1, 20, 30], |_| panic!("新增行不应替换列表"));
        assert_eq!(model.row_data(2), Some(30));
    }

    #[test]
    fn diagnostics_ring_buffer_caps_events_and_tracks_scan_stats() {
        let mut log = DiagnosticsLog::default();
        log.record_scan_ok(42, 2, None);
        log.record_scan_ok(120, 0, Some("超时告警"));
        log.record_scan_err(&UnholdError::PermissionDenied("拒绝".into()));
        assert_eq!(log.total_scans, 3);
        assert_eq!(log.failed_scans, 1);
        assert_eq!(log.last_scan_duration_ms, 120);
        assert_eq!(log.max_scan_duration_ms, 120);
        assert_eq!(log.last_error.as_deref(), Some("权限不足"));

        for i in 0..(MAX_DIAGNOSTIC_EVENTS + 10) {
            log.push_event(format!("evt-{i}"));
        }
        assert_eq!(log.events.len(), MAX_DIAGNOSTIC_EVENTS);
        assert!(log.events.back().unwrap().ends_with("evt-41"));
    }

    #[test]
    fn reports_omit_private_paths_labels_and_raw_errors() {
        let mut dev = device("private-id");
        dev.display_name = "private-volume".into();
        let err = UnholdError::NotFound(r"X:\private-folder\file.txt".into());
        let diag = build_eject_diagnosis(&dev, &err);
        assert!(diag.title.contains("private-volume"));
        assert!(!diag.report.contains("private"));
        let mut log = DiagnosticsLog::default();
        log.record_scan_err(&err);
        log.record_scan_ok(50, 0, Some("/mnt/private-volume/file.txt"));
        assert!(log.events.iter().all(|e| !e.contains("private")));
        assert!(!log.last_error.unwrap().contains("private"));
    }

    #[test]
    fn reused_drive_letter_is_not_the_same_medium() {
        let a = device("E:");
        let mut b = a.clone();
        b.display_name = "新卷标".into();
        assert_eq!(device_key(&a), device_key(&b));
        assert!(a.same_medium(&b));
        b.identity = Some("second".into());
        assert!(!a.same_medium(&b));
        assert_ne!(device_key(&a), device_key(&b));
        assert!(!device_to_ui(&a, None, None).probe_known);
    }

    fn reader() -> LockEntry {
        LockEntry {
            pid: 17,
            started_at: Some(1),
            ppid: None,
            name: "reader".into(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: false,
            access_mode: AccessMode::ReadOnly,
            risk: RiskLevel::Safe,
            write_bytes_per_sec: 0,
            locked_paths: vec![],
            locked_paths_truncated: false,
            raw_handles: vec![1],
        }
    }

    #[test]
    fn location_requires_an_absolute_executable_path_but_not_release_permission() {
        let mut entry = reader();
        entry
            .locked_paths
            .push(std::env::temp_dir().join("document.txt"));
        let empty = HashSet::new();
        let row = |e: &LockEntry| {
            scan_to_lock_rows(std::slice::from_ref(e), 1, &HashMap::new(), false, &empty).remove(0)
        };
        assert!(!row(&entry).has_exe_path);
        entry.exe_path = Some("reader".into());
        assert!(!row(&entry).has_exe_path);
        entry.exe_path = Some(std::env::current_exe().unwrap());
        entry.is_system_critical = true;
        entry.risk = RiskLevel::ActiveWrite;
        let row = row(&entry);
        assert!(!row.can_release);
        assert!(row.has_exe_path);
    }

    #[test]
    fn refresh_preserves_unchanged_confirmation_and_invalidates_reused_pid() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut entry = reader();
        slot.finish(first.batch, vec![entry.clone()], true, true);
        let refresh = slot.refresh().unwrap();
        assert!(slot.lookup(first.batch, 17).is_some());
        slot.finish(refresh.batch, vec![entry.clone()], true, true);
        assert!(slot.lookup(first.batch, 17).is_some());
        let refresh = slot.refresh().unwrap();
        entry.started_at = Some(2);
        slot.finish(refresh.batch, vec![entry], true, true);
        assert!(slot.lookup(first.batch, 17).is_none());
        assert!(slot.lookup(refresh.batch, 17).is_some());
    }

    #[test]
    fn refresh_keeps_entry_batch_when_sibling_changes_or_paths_fluctuate() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut a = reader();
        a.locked_paths = vec![PathBuf::from(r"E:\a.txt")];
        slot.finish(first.batch, vec![a.clone()], true, true);

        // 后台刷新发现第二个进程且原进程打开了新文件，不应使正在确认中的原进程 batch 失效
        let r2 = slot.refresh().unwrap();
        let mut a_updated = a.clone();
        a_updated.locked_paths.push(PathBuf::from(r"E:\b.txt"));
        let mut b = reader();
        b.pid = 99;
        b.started_at = Some(5);
        slot.finish(r2.batch, vec![a_updated, b], true, true);
        assert!(slot.lookup(first.batch, 17).is_some());
        assert!(slot.lookup(r2.batch, 17).is_some());
        assert!(slot.lookup(r2.batch, 99).is_some());
        assert!(slot.lookup(first.batch, 99).is_none());
        let row = slot
            .lock_rows()
            .into_iter()
            .find(|row| row.pid == 17)
            .unwrap();
        assert_eq!(row.batch, r2.batch);
        assert_eq!(row.process_batch, first.batch);

        let r3 = slot.refresh().unwrap();
        slot.finish(r3.batch, vec![a], true, true);
        assert!(
            slot.prepare_release(row.process_batch, 17, ReleaseAction::ForceTerminate)
                .is_some()
        );
        assert!(
            slot.prepare_release(row.batch, 17, ReleaseAction::CloseHandleOnly)
                .is_none()
        );
    }

    #[test]
    fn handle_rotation_invalidates_the_row_even_when_paths_are_unchanged() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut entry = reader();
        entry.locked_paths = vec![PathBuf::from(r"E:\a.txt")];
        slot.finish(first.batch, vec![entry.clone()], true, true);
        let old = slot.lock_rows().remove(0);

        let next = slot.refresh().unwrap();
        entry.raw_handles = vec![2];
        slot.finish(next.batch, vec![entry], true, true);
        let current = slot.lock_rows().remove(0);
        assert!(
            slot.prepare_release(old.batch, 17, ReleaseAction::CloseHandleOnly)
                .is_none()
        );
        let release = slot
            .prepare_release(current.batch, 17, ReleaseAction::CloseHandleOnly)
            .unwrap();
        assert_eq!(release.entry.raw_handles, vec![2]);
        assert!(
            slot.prepare_release(old.process_batch, 17, ReleaseAction::ForceTerminate)
                .is_some()
        );
    }

    #[test]
    fn editor_close_needs_current_document_and_does_not_track_process_exit() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut entry = reader();
        entry.name = "notepad.exe".into();
        entry.locked_paths = vec!["/disk/a.txt".into()];
        slot.finish(first.batch, vec![entry.clone()], true, true);
        let row = slot.lock_rows().remove(0);
        let next = slot.refresh().unwrap();
        entry.locked_paths = vec!["/disk/b.txt".into()];
        slot.finish(next.batch, vec![entry], true, true);
        assert!(
            slot.prepare_release(row.batch, 17, ReleaseAction::GracefulClose)
                .is_none()
        );
        let close = slot
            .prepare_release(next.batch, 17, ReleaseAction::GracefulClose)
            .unwrap();
        assert!(close.previous_holders.is_none());
    }

    #[test]
    fn stale_rows_cannot_select_replacement_handles_or_windows() {
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        let mut entry = reader();
        entry.locked_paths = vec![PathBuf::from(r"E:\a.txt")];
        slot.finish(first.batch, vec![entry.clone()], true, true);
        let row = slot.lock_rows().remove(0);
        let next = slot.refresh().unwrap();
        entry.raw_handles = vec![2];
        entry.locked_paths = vec![PathBuf::from(r"E:\b.txt")];
        slot.finish(next.batch, vec![entry.clone()], true, true);
        for action in [
            ReleaseAction::CloseHandleOnly,
            ReleaseAction::CloseExplorerWindow,
        ] {
            assert!(slot.prepare_release(row.batch, 17, action).is_none());
            let current = slot.prepare_release(next.batch, 17, action).unwrap();
            assert_eq!(current.entry, entry);
            assert!(current.previous_holders.is_none());
        }
    }

    #[test]
    fn process_confirmation_expires_on_identity_or_write_access_change() {
        for changed in [
            LockEntry {
                access_mode: AccessMode::Write,
                ..reader()
            },
            LockEntry {
                user: Some("other".into()),
                ..reader()
            },
            LockEntry {
                started_at: Some(2),
                ..reader()
            },
        ] {
            let mut slot = ScanSlot::default();
            let first = slot.begin(LockTarget::Device(device("E:")));
            slot.finish(first.batch, vec![reader()], true, true);
            let next = slot.refresh().unwrap();
            slot.finish(next.batch, vec![changed], true, true);
            assert!(
                slot.prepare_release(first.batch, 17, ReleaseAction::ForceTerminate)
                    .is_none()
            );
        }
    }

    #[test]
    fn existing_or_unverified_instances_are_not_restarts() {
        let old = LockEntry {
            started_at: Some(100),
            ..reader()
        };
        let sibling = LockEntry {
            pid: 18,
            started_at: Some(120),
            ..reader()
        };
        let mut slot = ScanSlot::default();
        let first = slot.begin(LockTarget::Device(device("E:")));
        slot.finish(first.batch, vec![old.clone(), sibling.clone()], true, true);
        let snapshot = slot
            .prepare_release(first.batch, 17, ReleaseAction::GracefulClose)
            .unwrap();
        let previous = snapshot.previous_holders.unwrap();
        for candidate in [
            sibling,
            LockEntry {
                pid: 19,
                started_at: Some(150),
                user: Some("uid:1001".into()),
                ..reader()
            },
            LockEntry {
                pid: 19,
                started_at: Some(90),
                ..reader()
            },
            LockEntry {
                pid: 19,
                started_at: None,
                ..reader()
            },
        ] {
            assert!(detect_respawned_holder(&[candidate], &old, &previous).is_none());
        }
        let new = LockEntry {
            pid: 19,
            started_at: Some(150),
            ..reader()
        };
        assert!(detect_respawned_holder(&[old.clone(), new], &old, &previous).is_none());
    }

    #[test]
    fn detects_respawned_process_and_formats_supervisor_guidance() {
        let mut old = reader();
        old.pid = 4001;
        old.name = "gvfsd-trash".into();
        old.exe_path = Some(PathBuf::from("/usr/lib/gvfs/gvfsd-trash"));

        let mut respawned = old.clone();
        respawned.pid = 4088;
        respawned.started_at = Some(200);
        respawned.ppid = Some(1);

        let current_entries = [respawned.clone()];
        let found = detect_respawned_holder(
            &current_entries,
            &old,
            &HashSet::from([(old.pid, old.started_at)]),
        )
        .unwrap();
        assert_eq!(found.pid, 4088);

        let sup = system::ProcessSupervisorInfo {
            systemd_unit: Some("gvfs-daemon.service".into()),
            is_user_service: true,
            parent_pid: None,
            parent_name: None,
        };
        let text = format_respawn_guidance(&old, found, &sup, 2);
        assert!(text.contains("4001"));
        assert!(text.contains("4088"));
        assert!(text.contains("gvfs-daemon.service"));
        assert!(text.contains("疑似自动重启"));
        assert!(!text.contains("systemctl"));

        let parent_sup = system::ProcessSupervisorInfo {
            systemd_unit: None,
            is_user_service: false,
            parent_pid: Some(1234),
            parent_name: Some("wps".into()),
        };
        let text2 = format_respawn_guidance(&old, found, &parent_sup, 1);
        assert!(text2.contains("wps"));
        assert!(text2.contains("1234"));
    }
}
