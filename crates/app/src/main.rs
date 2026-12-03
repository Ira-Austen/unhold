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
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, SharedString};
use std::sync::Arc;
use tray::TrayCommand;
use unhold_core::model::ReleaseAction;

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
    {
        if system::relaunch_as_admin(false).is_ok() {
            #[cfg(windows)]
            return Ok(());
        }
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
    app.global::<Theme>().set_dark_mode(initial_settings.dark_mode);
    app.set_auto_refresh(initial_settings.auto_refresh);
    app.set_probe_ms(initial_settings.probe_ms as i32);
    app.set_auto_start(system::is_autostart_enabled());
    app.set_start_as_admin(initial_settings.start_as_admin);
    app.set_is_elevated(system::is_elevated());
    app.set_can_relaunch_admin(system::supports_admin_relaunch());
    app.set_show_wow64_warning(unhold_core::is_wow64_environment());

    let ctrl = AppController::new(app.as_weak(), initial_settings);

    // 绑定窗口原生文件拖放事件
    {
        let weak = app.as_weak();
        let ctrl_drop = Arc::clone(&ctrl);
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
                    ctrl_drop.set_active_tab(1);
                    ctrl_drop.scan_file_path(path_str);
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }

    // 点击关闭隐藏回托盘并休眠实时监测线程
    {
        let weak = app.as_weak();
        let ctrl_hide = Arc::clone(&ctrl);
        app.window().on_close_requested(move || {
            ctrl_hide.set_window_visible(false);
            if let Some(ui) = weak.upgrade() {
                let _ = ui.hide();
            }
            CloseRequestResponse::KeepWindowShown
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
        app.on_release_window(move |pid| {
            c.release_entry_by_pid(pid as u32, ReleaseAction::CloseExplorerWindow)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_graceful(move |pid| {
            c.release_entry_by_pid(pid as u32, ReleaseAction::GracefulClose)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_handle(move |pid| {
            c.release_entry_by_pid(pid as u32, ReleaseAction::CloseHandleOnly)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_force_kill(move |pid| {
            c.release_entry_by_pid(pid as u32, ReleaseAction::ForceTerminate)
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
        app.on_dark_mode_changed(move |dark| c.set_dark_mode(dark));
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

    // 启动跨平台系统托盘
    {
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
                    }
                });
                ctrl_tray.eject_device(dev_id, false);
            }
            TrayCommand::RelaunchAsAdmin => {
                ctrl_tray.relaunch_as_admin();
            }
            TrayCommand::Quit => {
                ctrl_tray.set_window_visible(false);
                let _ = slint::quit_event_loop();
            }
        });
        ctrl.attach_tray(tray_handle);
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

    // 首次拉取设备并展示主窗口
    ctrl.refresh_devices();
    if !start_minimized {
        ctrl.set_window_visible(true);
        app.show()?;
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
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{
            GetLastError, ERROR_ALREADY_EXISTS, LPARAM, WPARAM,
        };
        use windows::Win32::System::Threading::CreateMutexW;
        use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_APP};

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
            if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) } {
                if !hwnd.0.is_null() {
                    unsafe {
                        let _ = PostMessageW(Some(hwnd), WM_APP + 10, WPARAM(0), LPARAM(0));
                    }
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
