#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use fontique as _;

mod controller;
mod hotplug;
mod settings;
mod system;
mod tray;

slint::include_modules!();

use controller::AppController;
use settings::ThemeMode;
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::window::Theme as WinitTheme;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, SharedString};
use std::sync::Arc;
use tray::TrayCommand;
use unhold_core::model::ReleaseAction;

/// 计算目标主题模式对应的实际深/浅色
fn resolve_effective_dark(mode: ThemeMode, system_hint: Option<bool>) -> bool {
    match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => system_hint.unwrap_or_else(system::is_system_dark_mode),
    }
}

/// 同步系统原生窗口标题栏主题（跟随系统 / 浅色 / 深色）与 Slint 内置 Palette
fn sync_native_window_theme(app: &AppWindow, mode: ThemeMode, system_hint: Option<bool>) {
    let mut resolved_hint = system_hint;
    if mode == ThemeMode::System && resolved_hint.is_none() {
        let _ = app.window().with_winit_window(|win| {
            // 先解除强制覆盖，确保 winit 能读到最新系统主题并继续推送 ThemeChanged
            win.set_theme(None);
            if let Some(t) = win.theme() {
                resolved_hint = Some(t == WinitTheme::Dark);
            }
        });
    }

    let effective_dark = resolve_effective_dark(mode, resolved_hint);
    app.invoke_apply_color_scheme(effective_dark);

    let winit_override = match mode {
        ThemeMode::System => None,
        ThemeMode::Light => Some(WinitTheme::Light),
        ThemeMode::Dark => Some(WinitTheme::Dark),
    };
    let _ = app.window().with_winit_window(|win| {
        win.set_theme(winit_override);
        #[cfg(windows)]
        apply_windows_titlebar_theme(win, effective_dark);
    });
}

#[cfg(windows)]
fn apply_windows_titlebar_theme(win: &slint::winit_030::winit::window::Window, dark: bool) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;
    use windows::Win32::Foundation::{FreeLibrary, HWND, RECT};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetWindowRect, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        SetWindowPos,
    };
    use windows::core::{s, w};

    let hwnd = match win.window_handle() {
        Ok(handle) => match handle.as_raw() {
            RawWindowHandle::Win32(h) => HWND(h.hwnd.get() as *mut c_void),
            _ => return,
        },
        Err(_) => return,
    };

    type DwmSetWindowAttributeFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;

    unsafe {
        // 动态加载 dwmapi.dll，确保 Windows 7 上零静态导入风险
        let Ok(dwmapi) = LoadLibraryW(w!("dwmapi.dll")) else {
            return;
        };
        let Some(proc) = GetProcAddress(dwmapi, s!("DwmSetWindowAttribute")) else {
            let _ = FreeLibrary(dwmapi);
            return;
        };
        let set_attr: DwmSetWindowAttributeFn = std::mem::transmute(proc);

        // 1. 切换沉浸式深/浅色标题栏文字与按钮颜色（Win10 20H1+/Win11 用 20，旧版 Win10 回退 19）
        let dark_val: i32 = if dark { 1 } else { 0 };
        let hr = set_attr(
            hwnd,
            20, // DWMWA_USE_IMMERSIVE_DARK_MODE
            (&dark_val as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        if hr != 0 {
            let _ = set_attr(
                hwnd,
                19, // DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 1809-1909)
                (&dark_val as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }

        // 2. Windows 11 标题栏背景色与界面背景色无缝统一（COLORREF = 0x00BBGGRR）
        // 深色 #0f141d -> 0x001d140f；浅色 #f3f6fa -> 0x00faf6f3
        let caption_color: u32 = if dark { 0x001d140f } else { 0x00faf6f3 };
        let hr_caption = set_attr(
            hwnd,
            35, // DWMWA_CAPTION_COLOR (Win11 22000+)
            (&caption_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = FreeLibrary(dwmapi);

        // 3. 立即刷新非客户区标题栏：Win11 设置 caption color 后仅需 FRAMECHANGED；Win10 通过 1px 复原触发重绘
        if hr_caption == 0 {
            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        } else {
            let mut rect = RECT::default();
            if GetWindowRect(hwnd, &mut rect).is_ok() {
                let w = rect.right - rect.left;
                let h = rect.bottom - rect.top;
                let flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED;
                let _ = SetWindowPos(hwnd, None, 0, 0, w - 1, h, flags);
                let _ = SetWindowPos(hwnd, None, 0, 0, w, h, flags);
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let start_minimized = args.iter().any(|a| a == "--minimized");
    let is_elevated_relaunch = args.iter().any(|a| a == "--elevated-relaunch");

    let initial_settings = settings::AppSettings::load();

    // 若用户开启了「以管理员身份启动」，手动打开且当前非管理员时自动请求提权：
    // - Windows 弹出 UAC（用户点取消则自动以普通权限继续运行）
    // - Linux (UOS / 银河麒麟) 弹出 pkexec 密码框，提权成功后由新实例接管并通知旧实例退出
    if initial_settings.start_as_admin
        && !system::is_elevated()
        && !is_elevated_relaunch
        && !start_minimized
        && system::supports_admin_relaunch()
        && system::relaunch_as_admin(false).is_ok()
    {
        #[cfg(windows)]
        return Ok(());
    }

    // 单实例锁：二次启动直接唤起已有实例；提权重启时等待旧实例退出后无缝接管
    let _instance_guard = match single_instance::acquire_or_wake(is_elevated_relaunch) {
        single_instance::InstanceStatus::AlreadyRunning => return Ok(()),
        single_instance::InstanceStatus::Primary(guard) => guard,
    };

    // 默认采用 winit + CPU 软渲染（兼容 Win7 及国产信创无 3D 驱动环境）
    let _ = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select();

    let app = AppWindow::new()?;
    #[cfg(windows)]
    app.set_ui_font_family(SharedString::from("Microsoft YaHei"));
    let initial_theme_mode = initial_settings.effective_theme_mode();
    app.set_theme_mode(initial_theme_mode.to_ui_index());
    app.invoke_apply_color_scheme(resolve_effective_dark(initial_theme_mode, None));
    app.set_auto_refresh(initial_settings.auto_refresh);
    app.set_probe_ms(initial_settings.probe_ms as i32);
    app.set_auto_start(system::is_autostart_enabled());
    app.set_start_as_admin(initial_settings.start_as_admin);
    app.set_is_elevated(system::is_elevated());
    app.set_can_relaunch_admin(system::supports_admin_relaunch());
    app.set_show_wow64_warning(unhold_core::is_wow64_environment());

    let ctrl = AppController::new(app.as_weak(), initial_settings);

    // 绑定窗口原生文件拖放事件与系统深/浅色实时跟随事件
    {
        let weak = app.as_weak();
        let ctrl_win = Arc::clone(&ctrl);
        app.window().on_winit_window_event(move |_window, event| {
            match event {
                WindowEvent::HoveredFile(_) => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_active_tab(1);
                        ui.set_file_dragging_over(true);
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_file_dragging_over(false);
                    }
                }
                WindowEvent::DroppedFile(path) => {
                    let path_str = path.display().to_string();
                    if let Some(ui) = weak.upgrade() {
                        ui.set_active_tab(1);
                        ui.set_file_dragging_over(false);
                        ui.set_target_file_path(SharedString::from(&path_str));
                    }
                    ctrl_win.set_active_tab(1);
                    ctrl_win.scan_file_path(path_str);
                }
                WindowEvent::ThemeChanged(new_theme)
                    if ctrl_win.theme_mode() == ThemeMode::System =>
                {
                    let is_dark = *new_theme == WinitTheme::Dark;
                    let w = weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = w.upgrade() {
                            sync_native_window_theme(&ui, ThemeMode::System, Some(is_dark));
                        }
                    });
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }

    // 先启动跨平台系统托盘，再根据托盘是否可用决定窗口关闭行为（有托盘隐藏驻留，无托盘直接退出防幽灵进程）
    let tray_available = {
        let weak = app.as_weak();
        let ctrl_tray = Arc::clone(&ctrl);
        let tray_handle = tray::start_tray(move |cmd| match cmd {
            TrayCommand::ShowMain => {
                ctrl_tray.set_window_visible(true);
                ctrl_tray.refresh_devices();
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            }
            TrayCommand::ShowFileUnlock => {
                ctrl_tray.set_active_tab(1);
                ctrl_tray.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        ui.set_active_tab(1);
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            }
            TrayCommand::EjectDevice(dev_id) => {
                ctrl_tray.set_active_tab(0);
                ctrl_tray.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        ui.set_active_tab(0);
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
                ctrl_tray.eject_device(dev_id, true);
            }
            TrayCommand::RelaunchAsAdmin => {
                ctrl_tray.relaunch_as_admin();
            }
            TrayCommand::Quit => {
                ctrl_tray.set_window_visible(false);
                let _ = slint::quit_event_loop();
            }
        });
        let ok = tray_handle.is_available();
        ctrl.attach_tray(tray_handle);
        ok
    };

    // 点击关闭：托盘可用时隐藏回托盘并休眠监测线程（0% CPU）；无托盘宿主时正常退出，避免变成无法唤起的后台幽灵进程
    {
        let ctrl_hide = Arc::clone(&ctrl);
        app.window().on_close_requested(move || {
            ctrl_hide.set_window_visible(false);
            if !tray_available {
                let _ = slint::quit_event_loop();
            }
            CloseRequestResponse::HideWindow
        });
    }

    // 绑定所有 UI 回调
    {
        let c = Arc::clone(&ctrl);
        app.on_refresh_devices(move || c.refresh_devices());
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_inspect_device(move |id| c.inspect_device(id.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_eject_device(move |id, safe| c.eject_device(id.to_string(), safe));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_wait_and_eject_device(move |id| c.wait_and_eject_device(id.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_repair_device(move |id, fast| c.repair_device(id.to_string(), fast));
    }
    {
        let c = Arc::clone(&ctrl);
        let edit = Arc::clone(&ctrl);
        app.on_file_edited(move || edit.invalidate_file_scan());
        app.on_scan_file_path(move |p| c.scan_file_path(p.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_delete_target_path(move |p, use_trash| {
            c.delete_target_path(p.to_string(), use_trash)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_open_process_location(move |pid, batch| c.open_process_location(batch, pid as u32));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_window(move |pid, batch| {
            c.release_entry_by_pid(batch, pid as u32, ReleaseAction::CloseExplorerWindow)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_graceful(move |pid, batch| {
            c.release_entry_by_pid(batch, pid as u32, ReleaseAction::GracefulClose)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_handle(move |pid, batch| {
            c.release_entry_by_pid(batch, pid as u32, ReleaseAction::CloseHandleOnly)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_force_kill(move |pid, batch| {
            c.release_entry_by_pid(batch, pid as u32, ReleaseAction::ForceTerminate)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_request_deep_scan(move |is_dev| c.request_deep_scan(is_dev));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_tab_changed(move |tab| c.set_active_tab(tab));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_device_locks_closed(move || c.mark_device_locks_closed());
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_auto_refresh_changed(move |enabled| c.set_auto_refresh(enabled));
    }
    {
        let c = Arc::clone(&ctrl);
        let weak = app.as_weak();
        app.on_theme_mode_changed(move |idx| {
            let mode = ThemeMode::from_ui_index(idx);
            c.set_theme_mode(mode);
            if let Some(ui) = weak.upgrade() {
                sync_native_window_theme(&ui, mode, None);
            }
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_probe_ms_changed(move |ms| c.set_probe_ms(ms as u64));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_auto_start_changed(move |enabled| c.set_auto_start(enabled));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_start_as_admin_changed(move |enabled| c.set_start_as_admin(enabled));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_relaunch_as_admin_clicked(move || c.relaunch_as_admin());
    }

    // Linux 单实例唤醒 & 提权平滑替换监听线程
    #[cfg(target_os = "linux")]
    {
        let weak = app.as_weak();
        let ctrl_wake = Arc::clone(&ctrl);
        single_instance::start_linux_ipc_listener(
            move || {
                ctrl_wake.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            },
            move || {
                let _ = slint::quit_event_loop();
            },
        );
    }

    // 启动前台实时监测线程（窗口隐藏回托盘时通过 Condvar 彻底阻塞休眠）
    ctrl.start_live_monitor();

    // 启动纯事件驱动热插拔监听
    {
        let ctrl_hp = Arc::clone(&ctrl);
        hotplug::start_hotplug_listener(move || {
            ctrl_hp.refresh_devices();
        });
    }

    // 首次拉取设备并展示主窗口（若桌面无托盘宿主，则忽略 --minimized 直接显示窗口防失联）
    ctrl.refresh_devices();
    if !start_minimized || !tray_available {
        ctrl.set_window_visible(true);
        app.show()?;
        sync_native_window_theme(&app, initial_theme_mode, None);
    }

    slint::run_event_loop_until_quit()?;
    Ok(())
}

mod single_instance {
    pub enum InstanceStatus {
        Primary(#[allow(dead_code)] Guard),
        AlreadyRunning,
    }

    #[cfg(windows)]
    pub struct Guard(windows::Win32::Foundation::HANDLE);

    #[cfg(windows)]
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }

    #[cfg(windows)]
    pub fn acquire_or_wake(wait_for_previous: bool) -> InstanceStatus {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::time::Duration;
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LPARAM, WPARAM};
        use windows::Win32::System::Threading::CreateMutexW;
        use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_APP};
        use windows::core::PCWSTR;

        fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
            s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
        }

        let name = wide(r"Local\unhold_single_instance_mutex");
        let retries = if wait_for_previous { 20 } else { 1 };

        for attempt in 0..retries {
            let handle = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) };
            let Ok(handle) = handle else {
                return InstanceStatus::Primary(Guard(
                    windows::Win32::Foundation::HANDLE::default(),
                ));
            };

            if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                return InstanceStatus::Primary(Guard(handle));
            }

            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
            }

            if wait_for_previous && attempt + 1 < retries {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }

            let class_name = wide("unhold_wake_window");
            if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) }
                && !hwnd.0.is_null()
            {
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_APP + 10, WPARAM(0), LPARAM(0));
                }
            }
            return InstanceStatus::AlreadyRunning;
        }

        InstanceStatus::Primary(Guard(windows::Win32::Foundation::HANDLE::default()))
    }

    #[cfg(target_os = "linux")]
    pub struct Guard(std::path::PathBuf);

    #[cfg(target_os = "linux")]
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    fn socket_path() -> std::path::PathBuf {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("unhold.sock")
    }

    #[cfg(target_os = "linux")]
    pub fn acquire_or_wake(replace_previous: bool) -> InstanceStatus {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        // 提权后的新实例通过 UNHOLD_REPLACE_SOCK 通知原普通权限实例退出
        if replace_previous {
            if let Some(old_sock) = std::env::var_os("UNHOLD_REPLACE_SOCK") {
                if let Ok(mut stream) = UnixStream::connect(&old_sock) {
                    let _ = stream.write_all(b"QUIT\n");
                    drop(stream);
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }

        let path = socket_path();
        if let Ok(mut stream) = UnixStream::connect(&path) {
            if replace_previous {
                let _ = stream.write_all(b"QUIT\n");
                drop(stream);
                std::thread::sleep(Duration::from_millis(150));
            } else {
                let _ = stream.write_all(b"SHOW\n");
                return InstanceStatus::AlreadyRunning;
            }
        }
        let _ = std::fs::remove_file(&path);
        InstanceStatus::Primary(Guard(path))
    }

    #[cfg(target_os = "linux")]
    pub fn start_linux_ipc_listener<F, Q>(on_wake: F, on_quit: Q)
    where
        F: Fn() + Send + 'static,
        Q: Fn() + Send + 'static,
    {
        use std::io::Read;
        use std::os::unix::net::UnixListener;

        let path = socket_path();
        let _ = std::thread::Builder::new()
            .name("unhold-ipc-linux".into())
            .spawn(move || {
                let Ok(listener) = UnixListener::bind(&path) else {
                    return;
                };
                for mut stream in listener.incoming().flatten() {
                    let mut buf = String::new();
                    let _ = stream.read_to_string(&mut buf);
                    if buf.trim() == "QUIT" {
                        on_quit();
                        break;
                    } else {
                        on_wake();
                    }
                }
            });
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub struct Guard;

    #[cfg(not(any(windows, target_os = "linux")))]
    pub fn acquire_or_wake(_wait_for_previous: bool) -> InstanceStatus {
        InstanceStatus::Primary(Guard)
    }
}
