use crate::settings::{AppSettings, ThemeMode};
use crate::system;
use crate::tray::TrayHandle;
use crate::{AppWindow, DeviceItem, LockRow};
use slint::{ModelRc, SharedString, VecModel, Weak};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use unhold_core::model::{
    format_bytes, format_rate, AccessMode, DeviceKind, IoProbeSample, LockEntry, LockTarget,
    ReleaseAction, RemovableDevice, RiskLevel, ScanResult, UnholdError,
};
use unhold_core::risk::{assess_entry_risk, build_process_tree, is_explorer_process};
use unhold_core::traits::{
    DeviceProvider, DiskRepairer, IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector,
};
use unhold_core::{
    safe_delete_path, safe_eject_device, PlatformEngine, SafeEjectOptions,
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

pub struct AppController {
    ui_weak: Weak<AppWindow>,
    engine: PlatformEngine,
    tray: Arc<Mutex<Option<TrayHandle>>>,
    devices: Mutex<Vec<RemovableDevice>>,
    device_probes: Mutex<HashMap<String, IoProbeSample>>,
    busy_devices: Mutex<HashMap<String, String>>,
    settings: Mutex<AppSettings>,
    last_entries: Mutex<HashMap<u32, LockEntry>>,
    last_device_id: Mutex<Option<String>>,
    last_file_path: Mutex<Option<String>>,
    monitor_state: Mutex<MonitorState>,
    monitor_cv: Condvar,
    scan_in_flight: AtomicBool,
}

impl AppController {
    pub fn new(ui_weak: Weak<AppWindow>, initial_settings: AppSettings) -> Arc<Self> {
        let mut mon = MonitorState::default();
        mon.auto_refresh = initial_settings.auto_refresh;
        Arc::new(Self {
            ui_weak,
            engine: PlatformEngine::new(),
            tray: Mutex::new(None).into(),
            devices: Mutex::new(Vec::new()),
            device_probes: Mutex::new(HashMap::new()),
            busy_devices: Mutex::new(HashMap::new()),
            settings: Mutex::new(initial_settings),
            last_entries: Mutex::new(HashMap::new()),
            last_device_id: Mutex::new(None),
            last_file_path: Mutex::new(None),
            monitor_state: Mutex::new(mon),
            monitor_cv: Condvar::new(),
            scan_in_flight: AtomicBool::new(false),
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
        self.set_status(format!("外观主题已切换为「{}」", mode.display_label()), false);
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
            .spawn(move || loop {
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
                if ctrl
                    .scan_in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    continue;
                }

                struct InFlightGuard<'a>(&'a AtomicBool);
                impl Drop for InFlightGuard<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _guard = InFlightGuard(&ctrl.scan_in_flight);

                if active_tab == 0 {
                    ctrl.live_tick_devices(device_locks_open);
                } else if active_tab == 1 {
                    ctrl.live_tick_file();
                }
            });
    }

    fn live_tick_devices(&self, device_locks_open: bool) {
        let devices = match self.devices.lock() {
            Ok(g) => g.clone(),
            Err(_) => return,
        };
        if devices.is_empty() {
            return;
        }

        // 1. 轻量探测各外置设备的写流量状态灯（仅 200ms IOCTL / /sys/block，无句柄扫描）
        let mut updated_probes = HashMap::new();
        for dev in &devices {
            if let Ok(sample) = self.engine.probe_device_write(dev, 200) {
                updated_probes.insert(dev.id.clone(), sample);
            }
        }
        if let Ok(mut guard) = self.device_probes.lock() {
            *guard = updated_probes.clone();
        }
        self.push_devices_to_ui(&devices, &updated_probes);

        // 2. 若占用面板已展开，静默刷新当前选中设备的占用进程树（打开/关闭压缩包或文档实时反映）
        if device_locks_open {
            let selected_id = self.last_device_id.lock().ok().and_then(|g| g.clone());
            if let Some(dev_id) = selected_id {
                if let Some(dev) = devices.iter().find(|d| d.id.eq_ignore_ascii_case(&dev_id)) {
                    let target = LockTarget::Device(dev.clone());
                    if let Ok(mut scan) = self.engine.scan(&target) {
                        if let Some(sample) = updated_probes.get(&dev.id) {
                            scan.device_write_bps =
                                scan.device_write_bps.max(sample.write_bytes_per_sec);
                            scan.in_flight_io = scan.in_flight_io.max(sample.in_flight_io);
                            for entry in &mut scan.entries {
                                entry.risk = assess_entry_risk(
                                    entry.access_mode,
                                    entry.write_bytes_per_sec,
                                    scan.device_write_bps,
                                    scan.in_flight_io,
                                    entry.is_system_critical,
                                );
                            }
                        }
                        self.apply_device_scan(&dev.id, scan, true);
                    }
                }
            }
        }
    }

    fn live_tick_file(&self) {
        let path = self.last_file_path.lock().ok().and_then(|g| g.clone());
        let Some(path) = path else {
            return;
        };
        if !PathBuf::from(&path).exists() {
            return;
        }
        let target = LockTarget::from_path(&path);
        if let Ok(scan) = self.engine.scan(&target) {
            self.apply_file_scan(scan, true);
        }
    }

    pub fn refresh_devices(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || match ctrl.engine.list_removable_devices() {
            Ok(list) => {
                let tray_items: Vec<(String, String)> = list
                    .iter()
                    .map(|d| (d.id.clone(), d.display_name.clone()))
                    .collect();
                if let Ok(mut guard) = ctrl.devices.lock() {
                    *guard = list.clone();
                }
                if let Ok(tray_guard) = ctrl.tray.lock() {
                    if let Some(ref handle) = *tray_guard {
                        handle.update_devices(tray_items);
                    }
                }

                let probes = ctrl
                    .device_probes
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                ctrl.push_devices_to_ui(&list, &probes);

                // 若插入了外置设备且用户未手动收起，自动选中第一块设备并展开实时占用监测
                let auto_inspect_id = if let Ok(mut st) = ctrl.monitor_state.lock() {
                    let current_selected = ctrl.last_device_id.lock().ok().and_then(|g| g.clone());
                    let still_present = current_selected
                        .as_deref()
                        .map(|id| list.iter().any(|d| d.id.eq_ignore_ascii_case(id)))
                        .unwrap_or(false);

                    if list.is_empty() {
                        st.device_locks_open = false;
                        None
                    } else if !still_present && !st.user_collapsed_locks {
                        st.device_locks_open = true;
                        Some(list[0].id.clone())
                    } else if still_present && st.device_locks_open {
                        current_selected
                    } else {
                        None
                    }
                } else {
                    None
                };

                let count = list.len();
                let ui_weak = ctrl.ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        if count == 0 {
                            ui.set_show_device_locks(false);
                        }
                    }
                });

                if let Some(dev_id) = auto_inspect_id {
                    ctrl.inspect_device_inner(dev_id, true);
                }
            }
            Err(err) => {
                ctrl.set_status(format!("刷新设备列表失败：{err}"), true);
            }
        });
    }

    pub fn inspect_device(self: &Arc<Self>, device_id: String) {
        if let Ok(mut st) = self.monitor_state.lock() {
            st.device_locks_open = true;
            st.user_collapsed_locks = false;
            self.monitor_cv.notify_all();
        }
        self.inspect_device_inner(device_id, false);
    }

    fn inspect_device_inner(self: &Arc<Self>, device_id: String, silent: bool) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let Some(dev) = ctrl.find_cached_device(&device_id) else {
                if !silent {
                    ctrl.set_status(format!("未找到设备 {device_id}，请先刷新列表"), true);
                }
                return;
            };
            if !silent {
                ctrl.set_status(
                    format!("正在扫描 {} 的占用进程与写流量...", dev.display_name),
                    false,
                );
            }
            if let Ok(mut last) = ctrl.last_device_id.lock() {
                *last = Some(dev.id.clone());
            }

            let target = LockTarget::Device(dev.clone());
            let probe = ctrl.engine.probe_device_write(&dev, 250).unwrap_or_default();
            if let Ok(mut probes) = ctrl.device_probes.lock() {
                probes.insert(dev.id.clone(), probe);
                if let Ok(devs) = ctrl.devices.lock() {
                    ctrl.push_devices_to_ui(&devs, &probes);
                }
            }

            match ctrl.engine.scan(&target) {
                Ok(mut scan) => {
                    let has_write_handle = scan
                        .entries
                        .iter()
                        .any(|e| e.access_mode == AccessMode::Write);
                    let unknown_high_priv =
                        scan.entries.is_empty() && scan.inaccessible_process_count > 0;

                    scan.device_write_bps = probe.write_bytes_per_sec;
                    scan.in_flight_io = if probe.write_bytes_per_sec > 0
                        || (probe.in_flight_io > 0 && (has_write_handle || unknown_high_priv))
                    {
                        probe.in_flight_io
                    } else {
                        0
                    };
                    if scan.device_write_bps == 0 && scan.in_flight_io == 0 {
                        for entry in &mut scan.entries {
                            entry.write_bytes_per_sec = 0;
                        }
                    }
                    for entry in &mut scan.entries {
                        entry.risk = assess_entry_risk(
                            entry.access_mode,
                            entry.write_bytes_per_sec,
                            scan.device_write_bps,
                            scan.in_flight_io,
                            entry.is_system_critical,
                        );
                    }
                    ctrl.apply_device_scan(&dev.id, scan, silent);
                }
                Err(err) => {
                    if !silent {
                        ctrl.set_status(format!("扫描失败：{err}"), true);
                    }
                }
            }
        });
    }

    pub fn eject_device(self: &Arc<Self>, device_id: String, release_safe: bool) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let Some(dev) = ctrl.find_cached_device(&device_id) else {
                ctrl.set_status(format!("未找到设备 {device_id}"), true);
                return;
            };
            if ctrl.is_device_busy(&dev.id) {
                return;
            }
            if let Ok(mut last) = ctrl.last_device_id.lock() {
                *last = Some(dev.id.clone());
            }
            ctrl.set_device_busy(&dev.id, Some("弹出中..."));
            ctrl.set_status(
                format!("正在安全解除占用并弹出 {}...", dev.display_name),
                false,
            );

            // 前置快速写流量检测：精准区分「后台缓存正在落盘」与「用户程序正在持续写入」
            let pre_probe = ctrl.engine.probe_device_write(&dev, 250).unwrap_or_default();
            if pre_probe.is_active() {
                ctrl.update_single_probe(&dev.id, pre_probe);
                let target = LockTarget::Device(dev.clone());
                let scan_opt = ctrl.engine.scan(&target).ok();
                let has_write_handle = scan_opt
                    .as_ref()
                    .map(|s| s.entries.iter().any(|e| e.access_mode == AccessMode::Write))
                    .unwrap_or(false);

                if !has_write_handle {
                    // 无用户进程持有写入句柄 -> 纯属系统内存脏页回写落盘中，自动等待落盘完成并弹出
                    ctrl.run_wait_for_flush_and_eject(dev, release_safe);
                    return;
                }

                // 存在活跃写入句柄 -> 弹窗高危拦截，同时提供「等待写入完成后自动弹出」选项
                ctrl.set_device_busy(&dev.id, None);
                if let Some(mut s) = scan_opt {
                    s.device_write_bps = pre_probe.write_bytes_per_sec;
                    s.in_flight_io = pre_probe.in_flight_io;
                    for entry in &mut s.entries {
                        entry.risk = assess_entry_risk(
                            entry.access_mode,
                            entry.write_bytes_per_sec,
                            s.device_write_bps,
                            s.in_flight_io,
                            entry.is_system_critical,
                        );
                    }
                    if let Ok(mut st) = ctrl.monitor_state.lock() {
                        st.device_locks_open = true;
                        st.user_collapsed_locks = false;
                    }
                    ctrl.apply_device_scan(&dev.id, s, true);
                }
                let dirty_hint = if pre_probe.pending_dirty_bytes >= 1024 * 1024 {
                    format!("，待落盘缓存约 {}", format_bytes(pre_probe.pending_dirty_bytes))
                } else {
                    String::new()
                };
                let detail = format!(
                    "检测到设备 {} 正在写入数据！\n当前写入速率：{}{}，在途 I/O 队列：{}\n\n为防止文件丢失或文件系统损坏，已禁止直接弹出。可点击「等待写入完成后自动弹出」，或等传输完毕后再试。",
                    dev.display_name,
                    format_rate(pre_probe.write_bytes_per_sec),
                    dirty_hint,
                    pre_probe.in_flight_io
                );
                ctrl.show_active_write_dialog(
                    "高危拦截：设备正在写入数据",
                    detail,
                    Some(dev.id.clone()),
                );
                ctrl.notify_tray(
                    "unhold — 写入高危拦截",
                    &format!(
                        "{} 正在写入 ({})，已中止弹出",
                        dev.display_name,
                        format_rate(pre_probe.write_bytes_per_sec)
                    ),
                    true,
                );
                ctrl.set_status("检测到活跃写入，已暂停弹出（可选择等待完成后自动弹出）".into(), true);
                return;
            }

            ctrl.execute_final_eject(&dev, release_safe);
        });
    }

    /// 用户在高危拦截弹窗点击「等待写入完成后自动弹出」
    pub fn wait_and_eject_device(self: &Arc<Self>, device_id: String) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let Some(dev) = ctrl.find_cached_device(&device_id) else {
                ctrl.set_status(format!("未找到设备 {device_id}"), true);
                return;
            };
            if ctrl.is_device_busy(&dev.id) {
                return;
            }
            ctrl.run_wait_for_flush_and_eject(dev, true);
        });
    }

    /// 持续监测落盘进度并在后台主动 syncfs 加速刷盘，待写速率归零后自动完成安全弹出
    fn run_wait_for_flush_and_eject(
        self: &Arc<Self>,
        dev: RemovableDevice,
        release_safe: bool,
    ) {
        self.set_device_busy(&dev.id, Some("落盘中..."));
        self.set_status(
            format!(
                "检测到 {} 正在将缓存写入磁盘，请勿拔出，落盘完成后将自动弹出...",
                dev.display_name
            ),
            false,
        );

        let flush_done = Arc::new(AtomicBool::new(false));
        let flush_started = Arc::new(AtomicBool::new(false));
        let started = Instant::now();
        let max_wait = Duration::from_secs(600); // 最长安全等待 10 分钟
        let mut quiet_streak = 0u32;
        let mut last_toast = Instant::now() - Duration::from_secs(10);

        loop {
            if started.elapsed() > max_wait {
                self.set_device_busy(&dev.id, None);
                self.set_status(
                    format!("等待 {} 落盘超时（10 分钟），请检查设备连接或写入任务", dev.display_name),
                    true,
                );
                return;
            }

            // 确认设备未被用户中途强拔
            if let Ok(live_devs) = self.engine.list_removable_devices() {
                if !live_devs.iter().any(|d| d.id.eq_ignore_ascii_case(&dev.id)) {
                    self.set_device_busy(&dev.id, None);
                    self.refresh_devices();
                    self.set_status(format!("设备 {} 已移除", dev.display_name), true);
                    return;
                }
            }

            let sample = self.engine.probe_device_write(&dev, 500).unwrap_or_default();
            self.update_single_probe(&dev.id, sample);

            // 检查是否还有进程在持续写新数据；一旦无写入句柄，立即启动后台 syncfs 加速刷盘
            let has_write_handle = self
                .engine
                .scan(&LockTarget::Device(dev.clone()))
                .map(|s| s.entries.iter().any(|e| e.access_mode == AccessMode::Write))
                .unwrap_or(false);

            if !has_write_handle
                && flush_started
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                let engine_clone = self.engine.clone();
                let dev_clone = dev.clone();
                let done_flag = Arc::clone(&flush_done);
                let _ = thread::Builder::new()
                    .name("unhold-syncfs-worker".into())
                    .spawn(move || {
                        let _ = engine_clone.flush_device_cache(&dev_clone);
                        done_flag.store(true, Ordering::SeqCst);
                    });
            }

            let flushing_finished = flush_started.load(Ordering::SeqCst)
                && flush_done.load(Ordering::SeqCst);

            if !sample.is_active() && !has_write_handle && flushing_finished {
                quiet_streak += 1;
                if quiet_streak >= 2 {
                    break;
                }
            } else {
                quiet_streak = 0;
                if last_toast.elapsed() >= Duration::from_millis(2400) {
                    let rate_part = if sample.write_bytes_per_sec > 0 {
                        format_rate(sample.write_bytes_per_sec)
                    } else if has_write_handle {
                        "等待写入结束".into()
                    } else {
                        "正在刷盘".into()
                    };
                    let dirty_part = if sample.pending_dirty_bytes >= 1024 * 1024 {
                        format!(" · 待落盘约 {}", format_bytes(sample.pending_dirty_bytes))
                    } else {
                        String::new()
                    };
                    self.set_status(
                        format!(
                            "{} 落盘中（{rate_part}{dirty_part}），请勿拔出...",
                            dev.display_name
                        ),
                        false,
                    );
                    last_toast = Instant::now();
                }
            }

            thread::sleep(Duration::from_millis(250));
        }

        self.set_device_busy(&dev.id, Some("弹出中..."));
        self.execute_final_eject(&dev, release_safe);
    }

    fn execute_final_eject(self: &Arc<Self>, dev: &RemovableDevice, release_safe: bool) {
        let probe_ms = self
            .settings
            .lock()
            .map(|c| c.probe_ms)
            .unwrap_or(500);

        let res = safe_eject_device(
            &self.engine,
            dev,
            SafeEjectOptions {
                release_safe,
                force: false,
                probe_ms,
            },
        );
        self.set_device_busy(&dev.id, None);

        match res {
            Ok(outcome) => {
                let msg = format!("[{}] {}", outcome.device_id, outcome.message);
                self.set_status(msg.clone(), false);
                self.notify_tray("unhold — 安全弹出成功", &msg, false);
                if let Ok(mut st) = self.monitor_state.lock() {
                    st.device_locks_open = false;
                }
                let ui_weak = self.ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.set_show_device_locks(false);
                    }
                });
                self.refresh_devices();
            }
            Err(UnholdError::ActiveWriteBlocked {
                write_bps,
                in_flight_io,
                scan,
            }) => {
                if let Some(s) = scan {
                    if let Ok(mut st) = self.monitor_state.lock() {
                        st.device_locks_open = true;
                        st.user_collapsed_locks = false;
                    }
                    self.apply_device_scan(&dev.id, *s, true);
                }
                let detail = format!(
                    "检测到设备 {} 正在进行活跃磁盘写入！\n当前写入速率：{}，在途 I/O 队列：{}\n\n为防止文件系统损坏或数据丢失，已禁止一键强杀。可点击「等待写入完成后自动弹出」。",
                    dev.display_name,
                    format_rate(write_bps),
                    in_flight_io
                );
                self.show_active_write_dialog(
                    "高危拦截：设备正在写入数据",
                    detail,
                    Some(dev.id.clone()),
                );
                self.notify_tray(
                    "unhold — 写入高危拦截",
                    &format!(
                        "{} 正在写入 ({})，已中止弹出",
                        dev.display_name,
                        format_rate(write_bps)
                    ),
                    true,
                );
                self.set_status("高危拦截：检测到活跃写入流量，已中止弹出".into(), true);
            }
            Err(UnholdError::Busy { message, scan }) => {
                if let Some(s) = scan {
                    if let Ok(mut st) = self.monitor_state.lock() {
                        st.device_locks_open = true;
                        st.user_collapsed_locks = false;
                    }
                    self.apply_device_scan(&dev.id, *s, true);
                }
                self.set_status(message, true);
            }
            Err(err) => {
                self.set_status(format!("弹出失败：{err}"), true);
            }
        }
    }

    /// 扫描并修复外置存储文件系统（fast = true 使用官方快速安全模式；false 使用完整校验）
    pub fn repair_device(self: &Arc<Self>, device_id: String, fast: bool) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let Some(dev) = ctrl.find_cached_device(&device_id) else {
                ctrl.set_status(format!("未找到设备 {device_id}"), true);
                return;
            };
            if ctrl.is_device_busy(&dev.id) {
                return;
            }
            ctrl.set_device_busy(&dev.id, Some(if fast { "快修中..." } else { "修复中..." }));

            // 修复前安全风控：若设备正处于活跃写入/落盘中，严禁直接卸载修复
            let probe = ctrl.engine.probe_device_write(&dev, 300).unwrap_or_default();
            if probe.is_active() {
                ctrl.set_device_busy(&dev.id, None);
                ctrl.set_status(
                    format!(
                        "{} 正在写入或落盘中（{}），请等待落盘完成后再执行扫描修复",
                        dev.display_name,
                        format_rate(probe.write_bytes_per_sec)
                    ),
                    true,
                );
                return;
            }

            let mode_txt = if fast { "快速扫描修复" } else { "完整扫描修复" };
            ctrl.set_status(
                format!("正在对 {} 执行{mode_txt}，请勿拔出...", dev.display_name),
                false,
            );

            let res = ctrl.engine.repair_device(&dev, fast);
            ctrl.set_device_busy(&dev.id, None);

            match res {
                Ok(outcome) => {
                    ctrl.refresh_devices();
                    ctrl.set_status(outcome.summary.clone(), false);
                    ctrl.notify_tray("unhold — 磁盘扫描修复", &outcome.summary, false);
                    if !outcome.launched_external {
                        let detail = if outcome.details.is_empty() {
                            outcome.summary.clone()
                        } else {
                            format!("{}\n\n{}", outcome.summary, outcome.details)
                        };
                        ctrl.show_info_dialog("磁盘扫描修复结果", detail);
                    }
                }
                Err(UnholdError::Busy { message, .. }) => {
                    ctrl.set_status(
                        format!("{message}，请先关闭占用程序后再修复"),
                        true,
                    );
                    ctrl.inspect_device(dev.id.clone());
                }
                Err(err) => {
                    ctrl.set_status(format!("扫描修复失败：{err}"), true);
                }
            }
        });
    }

    pub fn scan_file_path(self: &Arc<Self>, raw_path: String) {
        let trimmed = raw_path.trim().trim_matches('"').to_string();
        if trimmed.is_empty() {
            return;
        }
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            if let Ok(mut last) = ctrl.last_file_path.lock() {
                *last = Some(trimmed.clone());
            }
            ctrl.monitor_cv.notify_all();
            ctrl.set_status(format!("正在扫描路径占用：{trimmed}"), false);
            let target = LockTarget::from_path(&trimmed);
            match ctrl.engine.scan(&target) {
                Ok(scan) => ctrl.apply_file_scan(scan, false),
                Err(err) => ctrl.set_status(format!("扫描失败：{err}"), true),
            }
        });
    }

    pub fn delete_target_path(self: &Arc<Self>, raw_path: String, use_trash: bool) {
        let trimmed = raw_path.trim().trim_matches('"').to_string();
        if trimmed.is_empty() {
            return;
        }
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
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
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
                    if let Some(s) = scan {
                        ctrl.apply_file_scan(*s, true);
                    }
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
                    if let Some(s) = scan {
                        ctrl.apply_file_scan(*s, true);
                    }
                    ctrl.set_status(format!("删除遇阻：{message}"), true);
                }
                Err(err) => ctrl.set_status(format!("删除失败：{err}"), true),
            }
        });
    }

    pub fn release_entry_by_pid(self: &Arc<Self>, pid: u32, action: ReleaseAction) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let entry = ctrl
                .last_entries
                .lock()
                .ok()
                .and_then(|map| map.get(&pid).cloned());
            let Some(entry) = entry else {
                ctrl.set_status(format!("未在最近扫描结果中找到 PID {pid}"), true);
                return;
            };
            match ctrl.engine.release(&entry, action) {
                Ok(()) => {
                    ctrl.set_status(format!("已释放 {} (PID {pid})", entry.name), false);
                    if let Some(dev_id) = ctrl.last_device_id.lock().ok().and_then(|g| g.clone()) {
                        ctrl.inspect_device_inner(dev_id, true);
                    }
                    if let Some(fp) = ctrl.last_file_path.lock().ok().and_then(|g| g.clone()) {
                        ctrl.scan_file_path(fp);
                    }
                }
                Err(err) => ctrl.set_status(format!("释放失败：{err}"), true),
            }
        });
    }

    /// 按需拉起同目录 `unhold-cli scan <target> --elevate --json` 进行管理员深度扫描
    pub fn request_deep_scan(self: &Arc<Self>, is_device: bool) {
        let ctrl = Arc::clone(self);
        thread::spawn(move || {
            let target = if is_device {
                ctrl.last_device_id.lock().ok().and_then(|g| g.clone())
            } else {
                ctrl.last_file_path.lock().ok().and_then(|g| g.clone())
            };
            let Some(target) = target else {
                return;
            };

            let cli_name = if cfg!(windows) {
                "unhold-cli.exe"
            } else {
                "unhold-cli"
            };
            let cli_path = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|dir| dir.join(cli_name)))
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(cli_name));

            ctrl.set_status("正在请求管理员深度扫描...".into(), false);
            let output = Command::new(&cli_path)
                .args(["scan", &target, "--elevate", "--json"])
                .output();

            match output {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    match serde_json::from_str::<ScanResult>(&stdout) {
                        Ok(scan) => {
                            if is_device {
                                ctrl.apply_device_scan(&target, scan, true);
                            } else {
                                ctrl.apply_file_scan(scan, true);
                            }
                            ctrl.set_status("管理员深度扫描已完成".into(), false);
                        }
                        Err(e) => ctrl.set_status(format!("解析深度扫描结果失败：{e}"), true),
                    }
                }
                Ok(out) => {
                    let err_txt = String::from_utf8_lossy(&out.stderr);
                    ctrl.set_status(format!("深度扫描未完成：{}", err_txt.trim()), true);
                }
                Err(e) => {
                    ctrl.set_status(
                        format!("未找到提权助手 {} ({e})", cli_path.display()),
                        true,
                    );
                }
            }
        });
    }

    fn is_device_busy(&self, dev_id: &str) -> bool {
        let key = dev_id.to_ascii_uppercase();
        self.busy_devices
            .lock()
            .map(|g| g.contains_key(&key))
            .unwrap_or(false)
    }

    fn set_device_busy(&self, dev_id: &str, label: Option<&str>) {
        if let Ok(mut guard) = self.busy_devices.lock() {
            let key = dev_id.to_ascii_uppercase();
            if let Some(text) = label {
                guard.insert(key, text.to_string());
            } else {
                guard.remove(&key);
            }
        }
        if let (Ok(devs), Ok(probes)) = (self.devices.lock(), self.device_probes.lock()) {
            self.push_devices_to_ui(&devs, &probes);
        }
    }

    fn update_single_probe(&self, id: &str, sample: IoProbeSample) {
        if let Ok(mut probes) = self.device_probes.lock() {
            probes.insert(id.to_string(), sample);
            if let Ok(devs) = self.devices.lock() {
                self.push_devices_to_ui(&devs, &probes);
            }
        }
    }

    fn notify_tray(&self, title: &str, body: &str, is_error: bool) {
        if let Ok(guard) = self.tray.lock() {
            if let Some(ref handle) = *guard {
                handle.notify(title, body, is_error);
            }
        }
    }

    fn push_devices_to_ui(
        &self,
        list: &[RemovableDevice],
        probes: &HashMap<String, IoProbeSample>,
    ) {
        let busy_map = self
            .busy_devices
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let ui_items: Vec<DeviceItem> = list
            .iter()
            .map(|d| {
                let busy_label = busy_map.get(&d.id.to_ascii_uppercase()).cloned();
                device_to_ui(d, probes.get(&d.id).copied(), busy_label.as_deref())
            })
            .collect();
        let ui_weak = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_devices(ModelRc::from(Rc::new(VecModel::from(ui_items))));
            }
        });
    }

    fn find_cached_device(&self, id: &str) -> Option<RemovableDevice> {
        self.devices
            .lock()
            .ok()?
            .iter()
            .find(|d| d.id.eq_ignore_ascii_case(id))
            .cloned()
    }

    fn cache_entries(&self, entries: &[LockEntry]) {
        if let Ok(mut guard) = self.last_entries.lock() {
            for e in entries {
                guard.insert(e.pid, e.clone());
            }
        }
    }

    fn apply_device_scan(&self, device_id: &str, scan: ScanResult, silent: bool) {
        self.cache_entries(&scan.entries);
        let rows = scan_to_lock_rows(&scan);
        let summary = format_ui_scan_summary(&scan);
        let skipped = scan.inaccessible_process_count as i32;
        let dev_id = device_id.to_string();
        let ui_weak = self.ui_weak.clone();

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_selected_device_id(SharedString::from(dev_id));
                ui.set_show_device_locks(true);
                ui.set_device_lock_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
                ui.set_device_lock_summary(SharedString::from(summary));
                ui.set_device_inaccessible_count(skipped);
                if !silent {
                    ui.set_toast_visible(false);
                    ui.set_toast_is_error(false);
                    ui.set_toast_text(SharedString::from("扫描完成"));
                    ui.set_toast_visible(true);
                }
            }
        });
    }

    fn apply_file_scan(&self, scan: ScanResult, silent: bool) {
        self.cache_entries(&scan.entries);
        let rows = scan_to_lock_rows(&scan);
        let summary = format_ui_scan_summary(&scan);
        let skipped = scan.inaccessible_process_count as i32;
        let ui_weak = self.ui_weak.clone();

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_file_has_scanned(true);
                ui.set_file_lock_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
                ui.set_file_lock_summary(SharedString::from(summary));
                ui.set_file_inaccessible_count(skipped);
                if !silent {
                    ui.set_toast_visible(false);
                    ui.set_toast_is_error(false);
                    ui.set_toast_text(SharedString::from("扫描完成"));
                    ui.set_toast_visible(true);
                }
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
        id: SharedString::from(&d.id),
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
    if scan.entries.is_empty() {
        if scan.has_active_write() {
            format!("检测到磁盘写入 {}", format_rate(scan.device_write_bps))
        } else {
            "当前无进程占用".into()
        }
    } else if scan.has_active_write() {
        format!(
            "{} 个进程占用 · 正在写入 {}",
            scan.entries.len(),
            format_rate(scan.device_write_bps)
        )
    } else {
        format!("{} 个进程占用", scan.entries.len())
    }
}

fn short_access_label(mode: AccessMode) -> &'static str {
    match mode {
        AccessMode::WorkingDir => "目录停留",
        AccessMode::ReadOnly => "只读",
        AccessMode::MemoryMapped => "内存映射",
        AccessMode::Write => "写入",
        AccessMode::Unknown => "占用",
    }
}

fn short_risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "安全",
        RiskLevel::Caution => "谨慎",
        RiskLevel::ActiveWrite => "写入中",
    }
}

fn scan_to_lock_rows(scan: &ScanResult) -> Vec<LockRow> {
    build_process_tree(&scan.entries)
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
                ppid_text: SharedString::from(
                    e.ppid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".into()),
                ),
                depth: row.depth as i32,
                name: SharedString::from(&e.name),
                access_label: SharedString::from(short_access_label(e.access_mode)),
                risk_level,
                risk_label: SharedString::from(short_risk_label(e.risk)),
                write_rate_text: SharedString::from(rate_text),
                sample_path: SharedString::from(sample),
                is_explorer: is_explorer_process(&e.name),
                is_critical: e.is_system_critical,
                has_handles: !e.raw_handles.is_empty(),
            }
        })
        .collect()
}
