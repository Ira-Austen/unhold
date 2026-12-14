use crate::settings::{AppSettings, ThemeMode};
use crate::system;
use crate::tray::TrayHandle;
use crate::{AppWindow, DeviceItem, LockRow};
use slint::{ModelRc, SharedString, VecModel, Weak};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use unhold_core::model::{
    AccessMode, DeviceKind, IoProbeSample, LockEntry, LockTarget, ReleaseAction, RemovableDevice,
    RiskLevel, ScanResult, UnholdError, format_bytes, format_rate,
};
use unhold_core::risk::{build_process_tree, is_explorer_process};
use unhold_core::traits::{DeviceProvider, DiskRepairer, IoActivityProbe, VolumeEjector};
use unhold_core::{
    PlatformEngine, SafeEjectOptions, confirm_device, release_checked, safe_delete_path,
    safe_eject_device, scan_with_activity,
};

const LIVE_REFRESH_INTERVAL: Duration = Duration::from_millis(1500);

#[derive(Debug)]
struct MonitorState {
    window_visible: bool,
    auto_refresh: bool,
    active_tab: i32,
    device_locks_open: bool,
    user_collapsed_locks: bool,
}

impl Default for MonitorState {
    fn default() -> Self {
        Self {
            window_visible: false,
            auto_refresh: true,
            active_tab: 0,
            device_locks_open: false,
            user_collapsed_locks: false,
        }
    }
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

#[derive(Default)]
struct DeviceState {
    devices: Vec<RemovableDevice>,
    probes: HashMap<String, IoProbeSample>,
    busy: HashMap<String, String>,
}

impl DeviceState {
    fn items(&self) -> Vec<DeviceItem> {
        self.devices
            .iter()
            .map(|d| {
                device_to_ui(
                    d,
                    self.probes.get(&device_key(d)).copied(),
                    self.busy.get(d.operation_key()).map(String::as_str),
                )
            })
            .collect()
    }

    fn reserve(&mut self, dev: &RemovableDevice, label: &str) -> bool {
        use std::collections::hash_map::Entry;
        let Entry::Vacant(slot) = self.busy.entry(dev.operation_key().to_owned()) else {
            return false;
        };
        slot.insert(label.into());
        true
    }
}

#[derive(Clone)]
struct ScanRequest {
    batch: i32,
    target: LockTarget,
}
impl ScanRequest {
    fn new(target: LockTarget) -> Self {
        static NEXT: AtomicI32 = AtomicI32::new(1);
        Self {
            batch: NEXT.fetch_add(1, Ordering::Relaxed),
            target,
        }
    }
}

#[derive(Default)]
struct ScanSlot {
    request: Option<ScanRequest>,
    displayed: Option<i32>,
    entries: Vec<LockEntry>,
    pending: bool,
}
impl ScanSlot {
    fn begin(&mut self, target: LockTarget) -> ScanRequest {
        let request = ScanRequest::new(target);
        self.request = Some(request.clone());
        self.displayed = None;
        self.entries.clear();
        self.pending = true;
        request
    }
    fn current(&self, batch: i32) -> bool {
        self.request.as_ref().is_some_and(|r| r.batch == batch)
    }
    fn refresh(&mut self) -> Option<ScanRequest> {
        if self.pending {
            return None;
        }
        // 后台刷新期间仍可操作屏幕上的记录，执行前由核心层再次核实。
        let request = ScanRequest::new(self.request.as_ref()?.target.clone());
        self.pending = true;
        self.request = Some(request.clone());
        Some(request)
    }
    fn finish(&mut self, batch: i32, entries: Vec<LockEntry>) -> bool {
        if !self.current(batch) {
            return false;
        }
        if self.displayed.is_none() || self.entries != entries {
            self.displayed = Some(batch);
        }
        self.entries = entries;
        self.pending = false;
        true
    }
    fn lookup(&self, batch: i32, pid: u32) -> Option<(LockTarget, LockEntry)> {
        let request = self
            .request
            .as_ref()
            .filter(|_| self.displayed == Some(batch))?;
        Some((
            request.target.clone(),
            self.entries.iter().find(|e| e.pid == pid)?.clone(),
        ))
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
        })
    }

    pub fn attach_tray(&self, handle: TrayHandle) {
        if let Ok(mut guard) = self.tray.lock() {
            *guard = Some(handle);
        }
    }

    /// 窗口显隐状态变更：隐藏回托盘时后台实时监测线程彻底阻塞休眠（0% CPU）
    pub fn set_window_visible(&self, visible: bool) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.window_visible = visible;
            self.monitor_cv.notify_all();
        }
    }

    pub fn set_active_tab(&self, tab: i32) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.active_tab = tab;
            self.monitor_cv.notify_all();
        }
    }

    pub fn set_auto_refresh(&self, enabled: bool) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.auto_refresh = enabled;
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

    pub fn relaunch_as_admin(self: &Arc<Self>) {
        if system::is_elevated() {
            self.set_status("当前已以管理员身份运行".into(), false);
            return;
        }
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            #[cfg(target_os = "linux")]
            ctrl.set_status("请在系统弹出的窗口中输入管理员密码...".into(), false);

            match system::relaunch_as_admin(false) {
                Ok(()) => {
                    // Windows 下 ShellExecuteW("runas") 返回成功即表示用户已点“是”且新进程已启动；
                    // Linux 下由新进程通过 UNHOLD_REPLACE_SOCK 通知旧实例退出，避免取消密码框后窗口消失
                    #[cfg(windows)]
                    {
                        ctrl.set_window_visible(false);
                        let _ = slint::quit_event_loop();
                    }
                }
                Err(err) => {
                    ctrl.set_status(err, true);
                }
            }
        });
    }

    pub fn mark_device_locks_closed(&self) {
        *self.device_scan.lock().unwrap() = ScanSlot::default();
        if let Ok(mut st) = self.monitor_state.lock() {
            st.device_locks_open = false;
            st.user_collapsed_locks = true;
            self.monitor_cv.notify_all();
        }
    }

    /// 启动前台实时监测线程：
    /// - 主窗口不可见 / 关闭自动刷新 / 停留在设置页时，通过 Condvar 彻底阻塞休眠（0% CPU）
    /// - 主窗口可见时每 1.5s 自动刷新设备写流量灯与当前查看的占用进程列表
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
                        let (g, _) = match ctrl.monitor_cv.wait_timeout(st, LIVE_REFRESH_INTERVAL) {
                            Ok(res) => res,
                            Err(_) => return,
                        };
                        if !g.window_visible || !g.auto_refresh || g.active_tab == 2 {
                            continue;
                        }
                        (g.active_tab, g.device_locks_open)
                    };

                    let (active_tab, device_locks_open) = snapshot;
                    if active_tab == 0 {
                        ctrl.live_tick_devices(device_locks_open);
                    } else if active_tab == 1 {
                        ctrl.live_tick_file();
                    }
                }
            });
    }

    fn live_tick_devices(&self, open: bool) {
        let devices = self.state.lock().unwrap().devices.clone();
        let request = if open {
            self.device_scan.lock().unwrap().refresh()
        } else {
            None
        };
        for dev in devices {
            if request.as_ref().is_some_and(
                |req| matches!(&req.target, LockTarget::Device(d) if d.same_medium(&dev)),
            ) {
                continue;
            }
            let sample = self.engine.probe_device_write(&dev, 200).ok();
            self.record_probe(&dev, sample);
        }
        if let Some(req) = request {
            self.scan(req, true);
        }
        self.push_devices_to_ui();
    }

    fn live_tick_file(&self) {
        let request = self.file_scan.lock().unwrap().refresh();
        if let Some(req) = request {
            self.scan(req, true);
        }
    }

    pub fn refresh_devices(self: &Arc<Self>) {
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
                let items: Vec<_> = list
                    .iter()
                    .map(|d| (device_key(d), d.display_name.clone()))
                    .collect();
                {
                    let mut state = ctrl.state.lock().unwrap();
                    state
                        .probes
                        .retain(|key, _| items.iter().any(|(k, _)| k == key));
                    state.devices = list.clone();
                }
                if let Some(handle) = ctrl.tray.lock().unwrap().as_ref() {
                    handle.update_devices(items);
                }
                ctrl.push_devices_to_ui();
                let mut slot = ctrl.device_scan.lock().unwrap();
                let present = slot.request.as_ref().is_some_and(|req| {
                    matches!(&req.target, LockTarget::Device(d) if list.iter().any(|live| live.same_medium(d)))
                });
                if present {
                    return;
                }
                *slot = ScanSlot::default();
                drop(slot);
                if let Some(ui) = ctrl.ui_weak.upgrade() {
                    ui.set_show_device_locks(false);
                }
                let collapsed = ctrl.monitor_state.lock().unwrap().user_collapsed_locks;
                if !collapsed && let Some(first) = list.first() {
                    ctrl.inspect_device(device_key(first));
                }
            });
        });
    }

    pub fn inspect_device(self: &Arc<Self>, key: String) {
        let Some(dev) = self.find_cached_device(&key) else {
            self.set_status("设备已变化，请刷新".into(), true);
            return;
        };
        {
            let mut st = self.monitor_state.lock().unwrap();
            st.device_locks_open = true;
            st.user_collapsed_locks = false;
        }
        let req = self
            .device_scan
            .lock()
            .unwrap()
            .begin(LockTarget::Device(dev));
        if let Some(ui) = self.ui_weak.upgrade() {
            ui.set_show_device_locks(false);
        }
        let ctrl = self.clone();
        thread::spawn(move || ctrl.scan(req, false));
    }

    fn scan(&self, req: ScanRequest, silent: bool) {
        let result = scan_with_activity(&self.engine, &req.target, 250);
        self.apply_scan(req, result, silent);
    }

    fn run_device_task(
        self: &Arc<Self>,
        key: String,
        label: &str,
        task: impl FnOnce(&Arc<Self>, &RemovableDevice) -> Result<(), UnholdError> + Send + 'static,
    ) {
        let Some(dev) = self.find_cached_device(&key) else {
            self.set_status("原设备已移除或更换，请刷新".into(), true);
            return;
        };
        if !self.state.lock().unwrap().reserve(&dev, label) {
            self.set_status("同一物理设备已有任务运行".into(), true);
            return;
        }
        self.push_devices_to_ui();
        let ctrl = self.clone();
        thread::spawn(move || {
            let result = confirm_device(&ctrl.engine, &dev).and_then(|_| task(&ctrl, &dev));
            ctrl.state.lock().unwrap().busy.remove(dev.operation_key());
            ctrl.push_devices_to_ui();
            if let Err(err) = result {
                ctrl.set_status(format!("{} 操作中止，{err}", dev.display_name), true);
                ctrl.notify_tray("unhold — 设备操作中止", &err.to_string(), true);
            }
        });
    }

    pub fn eject_device(self: &Arc<Self>, key: String, release_safe: bool) {
        self.run_device_task(key, "弹出中...", move |ctrl, dev| {
            let scan = ctrl.device_activity(dev, 250)?;
            if scan.has_active_write() {
                if !has_possible_writer(&scan) {
                    return ctrl.wait_for_idle(dev, release_safe);
                }
                ctrl.show_active_write_dialog(
                    "检测到写入或在途 I/O，已暂停弹出",
                    format!(
                        "{} 写速率 {}，在途 I/O {}。请等待传输完成。",
                        dev.display_name,
                        scan.rate_label(),
                        scan.in_flight_io
                    ),
                    Some(device_key(dev)),
                );
                ctrl.notify_tray("unhold — 已暂停弹出", &dev.display_name, true);
                return Ok(());
            }
            ctrl.execute_final_eject(dev, release_safe)
        });
    }

    fn device_activity(&self, dev: &RemovableDevice, ms: u64) -> Result<ScanResult, UnholdError> {
        let scan = scan_with_activity(&self.engine, &LockTarget::Device(dev.clone()), ms)?;
        self.record_probe(dev, scan_sample(&scan));
        self.push_devices_to_ui();
        if let Some(reason) = &scan.probe_error {
            return Err(UnholdError::System(format!("写入状态未知，{reason}")));
        }
        Ok(scan)
    }

    pub fn wait_and_eject_device(self: &Arc<Self>, key: String) {
        self.run_device_task(key, "落盘中...", |ctrl, dev| {
            ctrl.wait_for_idle(dev, true)
        });
    }

    fn wait_for_idle(
        self: &Arc<Self>,
        dev: &RemovableDevice,
        release_safe: bool,
    ) -> Result<(), UnholdError> {
        if dev.identity.is_none() {
            return Err(UnholdError::Unsupported(
                "无法持续确认介质身份，请在写入完成后手动弹出".into(),
            ));
        }
        self.set_status(
            format!("正在等待 {} 落盘，请勿拔出", dev.display_name),
            false,
        );
        let start = Instant::now();
        let mut flushed = false;
        let mut quiet = 0;
        while start.elapsed() < Duration::from_secs(600) {
            confirm_device(&self.engine, dev)?;
            let scan = self.device_activity(dev, 500)?;
            if has_possible_writer(&scan) {
                flushed = false;
                quiet = 0;
            } else if !flushed {
                confirm_device(&self.engine, dev)?;
                self.engine.flush_device_cache(dev)?;
                flushed = true;
            } else if !scan.has_active_write() {
                quiet += 1;
                if quiet >= 2 {
                    return self.execute_final_eject(dev, release_safe);
                }
            } else {
                quiet = 0;
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err(UnholdError::System(
            "等待落盘超时，请检查设备和写入任务".into(),
        ))
    }

    fn execute_final_eject(
        self: &Arc<Self>,
        dev: &RemovableDevice,
        release_safe: bool,
    ) -> Result<(), UnholdError> {
        let probe_ms = self.settings.lock().unwrap().probe_ms;
        match safe_eject_device(
            &self.engine,
            dev,
            SafeEjectOptions {
                release_safe,
                force: false,
                probe_ms,
            },
        ) {
            Ok(outcome) => {
                let msg = format!("[{}] {}", outcome.device_id, outcome.message);
                self.set_status(msg.clone(), false);
                self.notify_tray("unhold — 设备操作结果", &msg, false);
                self.refresh_devices();
                Ok(())
            }
            Err(err @ UnholdError::ActiveWriteBlocked { .. }) => {
                self.show_active_write_dialog("已暂停弹出", err.to_string(), Some(device_key(dev)));
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub fn repair_device(self: &Arc<Self>, key: String, fast: bool) {
        self.run_device_task(
            key,
            if fast { "快修中..." } else { "修复中..." },
            move |ctrl, dev| {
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
        *self.file_scan.lock().unwrap() = ScanSlot::default();
        if let Some(ui) = self.ui_weak.upgrade() {
            ui.set_file_has_scanned(false);
            ui.set_file_lock_rows(ModelRc::default());
            ui.set_file_lock_summary(SharedString::default());
            ui.set_file_inaccessible_count(0);
        }
    }

    pub fn scan_file_path(self: &Arc<Self>, raw_path: String) {
        let trimmed = raw_path.trim().trim_matches('"');
        self.invalidate_file_scan();
        if trimmed.is_empty() {
            return;
        }
        let req = self
            .file_scan
            .lock()
            .unwrap()
            .begin(LockTarget::from_path(trimmed));
        self.set_status(format!("正在扫描路径占用：{trimmed}"), false);
        let ctrl = self.clone();
        thread::spawn(move || ctrl.scan(req, false));
    }

    pub fn delete_target_path(self: &Arc<Self>, raw_path: String, use_trash: bool) {
        let trimmed = raw_path.trim().trim_matches('"').to_string();
        if trimmed.is_empty() {
            return;
        }
        let req = self
            .file_scan
            .lock()
            .unwrap()
            .begin(LockTarget::from_path(&trimmed));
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
                        *slot = ScanSlot::default();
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
                        None,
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

    pub fn release_entry_by_pid(self: &Arc<Self>, batch: i32, pid: u32, action: ReleaseAction) {
        let Some((target, entry)) = self.displayed_entry(batch, pid) else {
            return;
        };
        let ctrl = self.clone();
        thread::spawn(
            move || match release_checked(&ctrl.engine, &target, &entry, action) {
                Ok(()) => {
                    ctrl.set_status(format!("已处理 {} (PID {pid})", entry.name), false);
                    let request = {
                        let mut slot = ctrl
                            .scan_slot(matches!(target, LockTarget::Device(_)))
                            .lock()
                            .unwrap();
                        if slot.displayed == Some(batch) {
                            Some(slot.begin(target))
                        } else {
                            None
                        }
                    };
                    if let Some(req) = request {
                        ctrl.scan(req, true);
                    }
                }
                Err(e) => ctrl.set_status(format!("释放失败，{e}"), true),
            },
        );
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
            let Some(target) = slot.request.as_ref().map(|r| r.target.clone()) else {
                return;
            };
            slot.begin(target)
        };
        self.set_status("正在请求管理员深度扫描...".into(), false);
        let ctrl = self.clone();
        thread::spawn(move || {
            let result = deep_scan(&req.target);
            ctrl.apply_scan(req, result, false);
        });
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
        let weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let items = {
                let state = state.lock().unwrap();
                state.items()
            };
            ui.set_devices(ModelRc::from(Rc::new(VecModel::from(items))));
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
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut slot = slot.lock().unwrap();
            if !slot.current(req.batch) {
                return;
            }
            let scan = match result {
                Ok(scan) if scan.target == req.target.display_label() => scan,
                other => {
                    let msg = other
                        .err()
                        .map(|e| format!("扫描失败，{e}"))
                        .unwrap_or_else(|| "扫描目标已变化，请重试".into());
                    slot.finish(req.batch, vec![]);
                    drop(slot);
                    if let LockTarget::Device(dev) = &req.target {
                        let items = {
                            let mut state = state.lock().unwrap();
                            state.probes.remove(&device_key(dev));
                            state.items()
                        };
                        ui.set_devices(ModelRc::from(Rc::new(VecModel::from(items))));
                        ui.set_device_inaccessible_count(0);
                        ui.set_selected_device_id(device_key(dev).into());
                        ui.set_selected_device_label(dev.id.as_str().into());
                        ui.set_show_device_locks(true);
                        ui.set_device_lock_rows(ModelRc::default());
                        ui.set_device_lock_summary(msg.clone().into());
                    } else {
                        ui.set_file_inaccessible_count(0);
                        ui.set_file_has_scanned(true);
                        ui.set_file_lock_rows(ModelRc::default());
                        ui.set_file_lock_summary(msg.clone().into());
                    }
                    ui.set_toast_is_error(true);
                    ui.set_toast_text(msg.into());
                    ui.set_toast_visible(true);
                    return;
                }
            };
            let summary = format_ui_scan_summary(&scan);
            let skipped = scan.inaccessible_process_count as i32;
            let sample = scan_sample(&scan);
            let can_release = scan.probe_error.is_none() && !scan.has_active_write();
            slot.finish(req.batch, scan.entries);
            let rows = scan_to_lock_rows(
                &slot.entries,
                slot.displayed.unwrap_or(req.batch),
                can_release,
            );
            drop(slot);
            let rows = ModelRc::from(Rc::new(VecModel::from(rows)));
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
                    ui.set_devices(ModelRc::from(Rc::new(VecModel::from(items))));
                }
                ui.set_selected_device_id(key.into());
                ui.set_selected_device_label(dev.id.into());
                ui.set_show_device_locks(true);
                ui.set_device_lock_rows(rows);
                ui.set_device_lock_summary(summary.into());
                ui.set_device_inaccessible_count(skipped);
            } else {
                ui.set_file_has_scanned(true);
                ui.set_file_lock_rows(rows);
                ui.set_file_lock_summary(summary.into());
                ui.set_file_inaccessible_count(skipped);
            }
            if !silent {
                ui.set_toast_visible(false);
                ui.set_toast_is_error(scan.probe_error.is_some());
                ui.set_toast_text(scan.probe_error.as_deref().unwrap_or("扫描完成").into());
                ui.set_toast_visible(true);
            }
        });
    }

    fn show_active_write_dialog(&self, title: &str, detail: String, device_id: Option<String>) {
        let title = title.to_string();
        let dev_id = device_id.unwrap_or_default();
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_dialog_mode(0);
                ui.set_dialog_title(SharedString::from(title));
                ui.set_dialog_detail(SharedString::from(detail));
                ui.set_dialog_pending_device_id(SharedString::from(dev_id));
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
    serde_json::from_slice(&output.stdout)
        .map_err(|e| UnholdError::System(format!("无法解析扫描结果，{e}")))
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
    busy_label: Option<&str>,
) -> DeviceItem {
    let mounts = d
        .mount_points
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let space = if d.total_bytes > 0 {
        format!(
            "已用 {} / {}",
            format_bytes(d.used_bytes()),
            format_bytes(d.total_bytes)
        )
    } else {
        "未挂载或无介质".into()
    };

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
        mount_summary: SharedString::from(if mounts.is_empty() {
            "未挂载".to_string()
        } else {
            mounts
        }),
        space_summary: SharedString::from(space),
        usage_ratio: d.usage_ratio(),
        write_rate_text: SharedString::from(write_rate_text),
        is_writing,
        busy: busy_label.is_some(),
        busy_label: SharedString::from(busy_label.unwrap_or("弹出中...")),
        can_repair: d.kind != DeviceKind::OpticalDrive,
    }
}

fn format_ui_scan_summary(scan: &ScanResult) -> String {
    let holders = if !scan.entries.is_empty() {
        format!("{} 个进程占用", scan.entries.len())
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
    } else if scan.has_active_write() {
        format!("{holders} · 检测到进程写入")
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

fn scan_to_lock_rows(entries: &[LockEntry], batch: i32, can_release: bool) -> Vec<LockRow> {
    build_process_tree(entries)
        .into_iter()
        .map(|row| {
            let e = row.entry;
            let risk_level = match e.risk {
                RiskLevel::Safe => 0,
                RiskLevel::Caution => 1,
                RiskLevel::ActiveWrite => 2,
            };
            let rate_text = if e.write_bytes_per_sec > 0 {
                format_rate(e.write_bytes_per_sec)
            } else {
                String::new()
            };
            let sample = e
                .locked_paths
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_default();

            LockRow {
                pid: e.pid as i32,
                batch,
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
                risk_label: SharedString::from(short_risk_label(e.risk)),
                write_rate_text: SharedString::from(rate_text),
                sample_path: SharedString::from(sample),
                is_explorer: cfg!(windows) && is_explorer_process(&e.name),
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
            identity: Some("first".into()),
            mount_points: vec![],
            kind: DeviceKind::UsbFlash,
            total_bytes: 200,
            available_bytes: 100,
            can_eject_media: false,
            can_power_off: true,
        }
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
            scan_duration_ms: 0,
        };
        assert_eq!(
            format_ui_scan_summary(&scan),
            "在可访问的进程中未发现占用 · 在途 I/O 1"
        );
        scan.probe_error = Some("计数器不可用".into());
        assert_eq!(format_ui_scan_summary(&scan), "写入状态未知 · 计数器不可用");
        scan.probe_error = Some("扫描不完整，2 个磁盘句柄查询超时".into());
        assert_eq!(
            format_ui_scan_summary(&scan),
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
    fn old_results_cannot_overwrite_new_target_or_reopen_panel() {
        let mut slot = ScanSlot::default();
        let old = slot.begin(LockTarget::Device(device("E:")));
        let current = slot.begin(LockTarget::Device(device("F:")));
        assert!(slot.refresh().is_none());
        assert!(slot.finish(current.batch, vec![]));
        assert!(!slot.finish(old.batch, vec![]));
        let auto = slot.refresh().unwrap();
        slot = ScanSlot::default();
        assert!(!slot.finish(auto.batch, vec![]));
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
            raw_handles: vec![1],
        }
    }

    #[test]
    fn location_requires_an_absolute_executable_path_but_not_release_permission() {
        let mut entry = reader();
        entry
            .locked_paths
            .push(std::env::temp_dir().join("document.txt"));
        let row = |e: &LockEntry| scan_to_lock_rows(std::slice::from_ref(e), 1, false).remove(0);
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
        slot.finish(first.batch, vec![entry.clone()]);
        let refresh = slot.refresh().unwrap();
        assert!(slot.lookup(first.batch, 17).is_some());
        slot.finish(refresh.batch, vec![entry.clone()]);
        assert!(slot.lookup(first.batch, 17).is_some());
        let refresh = slot.refresh().unwrap();
        entry.started_at = Some(2);
        slot.finish(refresh.batch, vec![entry]);
        assert!(slot.lookup(first.batch, 17).is_none());
        assert!(slot.lookup(refresh.batch, 17).is_some());
    }
}
