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

#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
struct LinuxBackend {
    wayland: std::rc::Rc<std::cell::Cell<bool>>,
}

#[cfg(target_os = "linux")]
impl slint::winit_030::CustomApplicationHandler for LinuxBackend {
    fn resumed(
        &mut self,
        event_loop: &slint::winit_030::winit::event_loop::ActiveEventLoop,
    ) -> EventResult {
        use slint::winit_030::winit::platform::wayland::ActiveEventLoopExtWayland;

        self.wayland.set(event_loop.is_wayland());
        EventResult::Propagate
    }
}

#[cfg(target_os = "linux")]
impl LinuxBackend {
    async fn initialize_window(
        &self,
        ui: &AppWindow,
        show_on_start: bool,
        mut guard: single_instance::Guard,
    ) -> Result<single_instance::Guard, Box<dyn std::error::Error>> {
        if self.wayland.get() {
            // Wayland 的隐藏窗口不会创建，恢复时也需保留 app_id。
            // X11 上 set_xdg_app_id 会清空 WM_CLASS 的 instance。
            slint::set_xdg_app_id("unhold")?;
        } else {
            let win = ui.window().winit_window().await?;
            if let Some(xid) = linux_x11_window_id(&win) {
                apply_linux_x11_taskbar_hints(xid, true);
            }
        }
        // 在映射新窗口前先接管单实例并等待旧实例隐藏退出，避免 KWin/deepin-kwin
        // 同时看到两个同名主窗口而在标题后附加 "<2>"。
        guard.activate()?;
        if show_on_start {
            ui.show()?;
            if self.wayland.get() {
                ui.window().winit_window().await?;
            } else if let Ok(win) = ui.window().winit_window().await
                && let Some(xid) = linux_x11_window_id(&win)
            {
                // ui.show() 期间 Slint 会重写单尺寸 _NET_WM_ICON，立即补回多尺寸图标并清除隐藏状态。
                apply_linux_x11_taskbar_hints(xid, false);
            }
            sync_native_window_theme(ui, ThemeMode::from_ui_index(ui.get_theme_mode()), None);
        }
        Ok(guard)
    }
}

#[cfg(target_os = "linux")]
fn configure_linux_window_attributes(
    attrs: slint::winit_030::winit::window::WindowAttributes,
) -> slint::winit_030::winit::window::WindowAttributes {
    use slint::winit_030::winit::platform::wayland::WindowAttributesExtWayland;
    use slint::winit_030::winit::platform::x11::{WindowAttributesExtX11, WindowType};

    if tray::creating_tray_menu() {
        let attrs = attrs
            .with_transparent(false)
            .with_override_redirect(true)
            .with_x11_window_type(vec![WindowType::PopupMenu]);
        let attrs = WindowAttributesExtX11::with_name(attrs, "unhold-menu", "unhold");
        return WindowAttributesExtWayland::with_name(attrs, "unhold-menu", "unhold");
    }
    let attrs = attrs
        .with_transparent(false)
        .with_x11_window_type(vec![WindowType::Normal]);
    let attrs = WindowAttributesExtX11::with_name(attrs, "unhold", "unhold");
    WindowAttributesExtWayland::with_name(attrs, "unhold", "unhold")
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_x11_window_id(win: &slint::winit_030::winit::window::Window) -> Option<u32> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let handle = win.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Xlib(h) => u32::try_from(h.window).ok().filter(|&id| id != 0),
        RawWindowHandle::Xcb(h) => Some(h.window.get()),
        _ => None,
    }
}

/// 首次映射前补齐 UKUI 的窗口属性，映射后再请求窗口管理器清除隐藏状态。
#[cfg(target_os = "linux")]
fn apply_linux_x11_taskbar_hints(xwindow: u32, set_properties: bool) {
    use x11rb::connection::Connection;
    use x11rb::properties::{WmHints, WmHintsState};
    use x11rb::protocol::xproto::{
        AtomEnum, ClientMessageData, ClientMessageEvent, ConnectionExt as _, EventMask, PropMode,
    };
    use x11rb::rust_connection::RustConnection;
    use x11rb::wrapper::ConnectionExt as _;

    let Ok((conn, screen_num)) = RustConnection::connect(None) else {
        return;
    };
    let Some(root_win) = conn.setup().roots.get(screen_num).map(|s| s.root) else {
        return;
    };

    let intern = |name: &str| -> Option<u32> {
        conn.intern_atom(false, name.as_bytes())
            .ok()?
            .reply()
            .ok()
            .map(|r| r.atom)
            .filter(|&a| a != x11rb::NONE)
    };

    if set_properties {
        // 补齐 ICCCM WM_HINTS 与 WM_CLIENT_LEADER。
        let mut wm_hints = WmHints::get(&conn, xwindow)
            .ok()
            .and_then(|c| c.reply().ok())
            .flatten()
            .unwrap_or_default();
        wm_hints.input = Some(true);
        wm_hints.initial_state = Some(WmHintsState::Normal);
        wm_hints.window_group = Some(xwindow);
        let _ = wm_hints.set(&conn, xwindow);

        if let Some(client_leader) = intern("WM_CLIENT_LEADER") {
            let _ = conn.change_property32(
                PropMode::REPLACE,
                xwindow,
                client_leader,
                AtomEnum::WINDOW,
                &[xwindow],
            );
        }

        // 关联 unhold.desktop 与主题图标（优先写入实际 .desktop 绝对路径，兼容 KWin/UKUI 直接加载）。
        if let Some(utf8) = intern("UTF8_STRING") {
            if let Some(kde_desktop) = intern("_KDE_NET_WM_DESKTOP_FILE") {
                let desktop_value =
                    system::linux_desktop_file_path().unwrap_or_else(|| "unhold".into());
                let _ = conn.change_property8(
                    PropMode::REPLACE,
                    xwindow,
                    kde_desktop,
                    utf8,
                    desktop_value.as_bytes(),
                );
            }
            if let Some(gtk_app_id) = intern("_GTK_APPLICATION_ID") {
                let _ =
                    conn.change_property8(PropMode::REPLACE, xwindow, gtk_app_id, utf8, b"unhold");
            }
        }
    }

    // Slint 在 show 时可能重新写入单尺寸图标，映射后也要保留各档尺寸（含 UKUI 4.x 精确查询的 22x22）。
    if let Some(net_wm_icon) = intern("_NET_WM_ICON") {
        static ICONS: std::sync::LazyLock<Vec<u32>> = std::sync::LazyLock::new(|| {
            tray::build_net_wm_icon_cardinals(&[16, 22, 24, 32, 48, 64, 128])
        });
        let _ = conn.change_property32(
            PropMode::REPLACE,
            xwindow,
            net_wm_icon,
            AtomEnum::CARDINAL,
            &ICONS,
        );
    }
    if set_properties {
        // 独立的 X11 连接必须等服务器处理完属性写入，才能由 winit 映射窗口。
        let _ = conn.sync();
        return;
    }

    // 请求窗口管理器移除可能残留的 SKIP_TASKBAR / SKIP_PAGER 状态。
    if let (Some(wm_state), Some(skip_taskbar), Some(skip_pager)) = (
        intern("_NET_WM_STATE"),
        intern("_NET_WM_STATE_SKIP_TASKBAR"),
        intern("_NET_WM_STATE_SKIP_PAGER"),
    ) {
        let msg = ClientMessageEvent::new(
            32,
            xwindow,
            wm_state,
            ClientMessageData::from([0u32, skip_taskbar, skip_pager, 1u32, 0u32]),
        );
        let _ = conn.send_event(
            false,
            root_win,
            EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
            msg,
        );
    }

    let _ = conn.flush();
}

fn portable_error_log_dir(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let exe_dir = exe.parent()?;
    if let Some(app_dir) = exe_dir.parent()
        && exe_dir.file_name().is_some_and(|name| name == "bin")
        && app_dir.join("run.sh").is_file()
    {
        return Some(app_dir.to_path_buf());
    }
    Some(exe_dir.to_path_buf())
}

fn error_log_candidate_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    // 1. 优先落在便携包根目录（Linux `<app>/bin/unhold` 落在 `<app>/unhold-last-error.log`，其余落在主程序同目录）
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = portable_error_log_dir(&exe)
    {
        paths.push(dir.join("unhold-last-error.log"));
    }
    // 2. 若安装目录只读，自动回落至用户运行目录 / 临时目录
    #[cfg(target_os = "linux")]
    let fallback_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    #[cfg(not(target_os = "linux"))]
    let fallback_dir = std::env::temp_dir();
    paths.push(fallback_dir.join("unhold-last-error.log"));
    paths
}

fn record_fatal_error(kind: &str, detail: &str) {
    let line = format!(
        "[unhold {kind} pid={} elevated={}] {detail}\n",
        std::process::id(),
        system::is_elevated()
    );
    eprint!("{line}");
    for log_path in error_log_candidate_paths() {
        if std::fs::write(&log_path, &line).is_ok() {
            #[cfg(target_os = "linux")]
            if system::is_elevated() {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                use std::os::unix::fs::{MetadataExt, PermissionsExt};

                if let Some(parent) = log_path.parent()
                    && let Ok(meta) = std::fs::metadata(parent)
                    && meta.uid() > 0
                    && let Ok(c_path) = CString::new(log_path.as_os_str().as_bytes())
                {
                    unsafe {
                        let _ = libc::chown(c_path.as_ptr(), meta.uid(), meta.gid());
                    }
                }
                let _ =
                    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644));
            }
            return;
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            record_fatal_error("panic", &info.to_string());
            prev_hook(info);
        }));
    }

    let result = run_app();
    if let Err(ref err) = result {
        record_fatal_error("error", &err.to_string());
    }
    result
}

fn run_app() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let startup = parse_startup_args(&args);
    let is_elevated_relaunch = startup.is_elevated_relaunch;
    let start_minimized = startup.start_minimized
        && startup.scan_path.is_none()
        && !(cfg!(target_os = "linux") && is_elevated_relaunch);
    let initial_scan_path = startup
        .scan_path
        .as_deref()
        .map(absolute_scan_path)
        .transpose()?;

    let initial_settings = settings::AppSettings::load();

    // 若用户开启了「以管理员身份启动」，手动打开且当前非管理员时自动请求提权：
    // - Windows 弹出 UAC（用户点取消则自动以普通权限继续运行）
    // - Linux (UOS / 银河麒麟) 待 IPC 监听就绪后再通过后台线程拉起 pkexec，避免阻塞主线程或早于替换监听
    #[cfg(windows)]
    if initial_settings.start_as_admin
        && !system::is_elevated()
        && !is_elevated_relaunch
        && !start_minimized
        && system::supports_admin_relaunch()
        && system::relaunch_as_admin(false, initial_scan_path.as_deref()).is_ok()
    {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let should_auto_relaunch_admin = initial_settings.start_as_admin
        && !system::is_elevated()
        && !is_elevated_relaunch
        && !start_minimized
        && system::supports_admin_relaunch();

    // 普通启动立即唤醒已有实例。Linux 提权启动先准备独立监听，窗口显示成功后再接管。
    let instance =
        single_instance::acquire_or_wake(is_elevated_relaunch, initial_scan_path.as_deref());
    #[cfg(target_os = "linux")]
    let instance = instance?;
    let _instance_guard = match instance {
        single_instance::InstanceStatus::AlreadyRunning => return Ok(()),
        single_instance::InstanceStatus::Primary(guard) => guard,
    };

    // 在创建任何图形窗口之前就准备好用户级 PNG/SVG 图标与 unhold.desktop，
    // 确保 Wayland（kylin-wlcom / ukui-kwin）与 UKUI 任务栏在首次看到窗口时就能立即命中品牌图标。
    #[cfg(target_os = "linux")]
    let _ = system::ensure_linux_desktop_icon();

    // 默认采用 winit + CPU 软渲染（兼容 Win7 及国产信创无 3D 驱动环境）
    let selector = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into());
    #[cfg(target_os = "linux")]
    let linux_backend = LinuxBackend::default();
    #[cfg(target_os = "linux")]
    selector
        .with_winit_window_attributes_hook(configure_linux_window_attributes)
        .with_winit_custom_application_handler(linux_backend.clone())
        .select()?;
    #[cfg(not(target_os = "linux"))]
    let _ = selector.select();

    let app = AppWindow::new()?;
    app.set_app_version(SharedString::from(env!("CARGO_PKG_VERSION")));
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
    app.set_supports_file_properties(system::supports_file_properties());
    app.set_supports_context_menu(system::supports_context_menu());
    let ctx_state = system::context_menu_state();
    app.set_context_menu_enabled(ctx_state != system::ContextMenuState::Disabled);
    app.set_context_menu_stale(ctx_state == system::ContextMenuState::EnabledStale);
    app.set_show_wow64_warning(unhold_core::is_wow64_environment());

    let ctrl = AppController::new(app.as_weak(), initial_settings);

    #[cfg(target_os = "linux")]
    let linux_taskbar_pending = std::rc::Rc::new(std::cell::Cell::new(true));

    // 绑定窗口原生文件拖放事件（支持多文件防抖合并扫描）与系统深/浅色实时跟随事件
    {
        let weak = app.as_weak();
        let ctrl_win = Arc::clone(&ctrl);
        let drop_batch = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let pending = drop_batch.clone();
        let ctrl_drop = Arc::clone(&ctrl);
        #[cfg(target_os = "linux")]
        let taskbar_pending = linux_taskbar_pending.clone();
        app.on_scan_dropped_files(move || {
            let paths = std::mem::take(&mut *pending.borrow_mut());
            ctrl_drop.scan_file_paths(paths);
        });
        app.window().on_winit_window_event(move |window, event| {
            #[cfg(not(target_os = "linux"))]
            let _ = window;
            #[cfg(target_os = "linux")]
            if taskbar_pending.get()
                && matches!(
                    event,
                    WindowEvent::RedrawRequested | WindowEvent::Focused(true)
                )
                && window.is_visible()
            {
                taskbar_pending.set(false);
                if let Some(xid) = window.with_winit_window(linux_x11_window_id).flatten() {
                    apply_linux_x11_taskbar_hints(xid, false);
                }
            }
            match event {
                WindowEvent::HoveredFile(_) => {
                    if let Some(ui) = weak.upgrade() {
                        ctrl_win.set_active_tab(1);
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
                    if let Some(ui) = weak.upgrade() {
                        if ui.get_drop_ticks() == 0 {
                            drop_batch.borrow_mut().clear();
                            ctrl_win.invalidate_file_scan();
                            ctrl_win.set_active_tab(1);
                            ui.set_target_file_path(SharedString::default());
                            ui.set_file_multi_count(0);
                        }
                        drop_batch.borrow_mut().push(path.clone());
                        ui.set_drop_ticks(3);
                        ui.set_active_tab(1);
                        ui.set_file_dragging_over(false);
                    }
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
            TrayCommand::ShowMain | TrayCommand::RelaunchAsAdmin => {
                ctrl_tray.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    #[cfg(target_os = "linux")]
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
                if matches!(cmd, TrayCommand::RelaunchAsAdmin) {
                    // 系统可能在弹出密码框前拒绝请求，确保用户能看到失败原因。
                    ctrl_tray.relaunch_as_admin();
                } else {
                    ctrl_tray.refresh_devices();
                }
            }
            TrayCommand::ShowFileUnlock => {
                ctrl_tray.set_active_tab(1);
                ctrl_tray.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    #[cfg(target_os = "linux")]
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        ui.set_active_tab(1);
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            }
            TrayCommand::ScanFile(path) => {
                ctrl_tray.set_active_tab(1);
                ctrl_tray.set_window_visible(true);
                let w = weak.clone();
                let controller = ctrl_tray.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    #[cfg(target_os = "linux")]
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        ui.set_active_tab(1);
                        controller.scan_file_path(path);
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            }
            TrayCommand::EjectDevice(dev_id) => ctrl_tray.eject_device(dev_id),
            TrayCommand::CancelEject(dev_id) => ctrl_tray.cancel_device_task(dev_id),
            TrayCommand::Quit => {
                ctrl_tray.set_window_visible(false);
                #[cfg(target_os = "linux")]
                let _ = slint::invoke_from_event_loop(tray::hide_menu);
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
            #[cfg(target_os = "linux")]
            linux_taskbar_pending.set(true);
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
        app.on_show_device_details(move |id| c.show_device_details(id.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_inspect_device(move |id| c.inspect_device(id.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_eject_device(move |id| c.eject_device(id.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_eject_all_devices(move || c.eject_all_devices());
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_cancel_device_task(move |id| c.cancel_device_task(id.to_string()));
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
        let c = Arc::clone(&ctrl);
        app.on_rescan_files(move || c.rescan_files());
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
        app.on_copy_text(move |text, label| c.copy_text(text.to_string(), label.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_copy_process_exe_path(move |pid, batch| c.copy_process_exe_path(batch, pid as u32));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_copy_process_locked_paths(move |pid, batch| {
            c.copy_process_locked_paths(batch, pid as u32)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_open_path_location(move |path| c.open_path_location(path.to_string()));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_show_process_properties(move |pid, batch| {
            c.show_process_properties(batch, pid as u32)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_toggle_lock_row_expand(move |is_dev, pid, batch| {
            c.toggle_lock_row_expand(is_dev, batch, pid as u32)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_copy_eject_diagnosis(move || c.copy_eject_diagnosis());
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_dismiss_eject_diagnosis(move || c.dismiss_eject_diagnosis());
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_release_window(move |pid, batch| {
            c.release_entry_by_pid(batch, pid as u32, ReleaseAction::CloseExplorerWindow)
        });
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_focus_office(move |pid, batch| c.focus_office_window(batch, pid as u32));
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
    {
        let c = Arc::clone(&ctrl);
        app.on_context_menu_changed(move |enabled| c.set_context_menu(enabled));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_refresh_context_menu_clicked(move || c.set_context_menu(true));
    }
    {
        let c = Arc::clone(&ctrl);
        app.on_copy_diagnostics_clicked(move || c.copy_diagnostics_report());
    }

    #[cfg(target_os = "linux")]
    let instance_guard = _instance_guard;
    #[cfg(target_os = "linux")]
    let (ipc_quit_done_tx, ipc_quit_done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    #[cfg(target_os = "linux")]
    {
        let weak = app.as_weak();
        let weak_scan = app.as_weak();
        let weak_quit = app.as_weak();
        let ctrl_wake = Arc::clone(&ctrl);
        let ctrl_scan = Arc::clone(&ctrl);
        single_instance::start_linux_ipc_listener(
            &instance_guard,
            move || {
                ctrl_wake.set_window_visible(true);
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            },
            move |path| {
                ctrl_scan.set_active_tab(1);
                ctrl_scan.set_window_visible(true);
                let w = weak_scan.clone();
                let controller = ctrl_scan.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        ui.set_active_tab(1);
                        controller.scan_file_path(path);
                        let _ = ui.show();
                        let mode = ThemeMode::from_ui_index(ui.get_theme_mode());
                        sync_native_window_theme(&ui, mode, None);
                    }
                });
            },
            move || {
                // 先隐藏旧主窗口并退出事件循环，再等待主线程销毁窗口对象后放行新实例映射窗口，
                // 避免提权重启时 KWin/deepin-kwin 同时看到两个同名窗口而附加 "<2>"。
                let w = weak_quit.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    tray::hide_menu();
                    if let Some(ui) = w.upgrade() {
                        let _ = ui.hide();
                        let _ = ui.window().with_winit_window(|win| {
                            if linux_x11_window_id(win).is_some() {
                                let _ = win.inner_position();
                            }
                        });
                    }
                    let _ = slint::quit_event_loop();
                });
                let _ = ipc_quit_done_rx.recv_timeout(std::time::Duration::from_millis(400));
            },
        )?;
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
    #[cfg(target_os = "linux")]
    let auto_relaunch_scan = initial_scan_path.clone();
    let show_on_start = !start_minimized || !tray_available;
    if initial_scan_path.is_some() {
        app.set_active_tab(1);
        ctrl.set_active_tab(1);
    }
    if show_on_start {
        ctrl.set_window_visible(true);
    }
    #[cfg(not(target_os = "linux"))]
    if show_on_start {
        app.show()?;
        sync_native_window_theme(&app, initial_theme_mode, None);
    }
    if let Some(path) = initial_scan_path {
        ctrl.scan_file_path(path);
    }

    // 守卫随事件循环持有，初始化失败仍向启动者返回错误。
    #[cfg(target_os = "linux")]
    let startup_result = std::rc::Rc::new(std::cell::Cell::new(None));
    #[cfg(target_os = "linux")]
    {
        let ui = app.clone_strong();
        let result = startup_result.clone();
        slint::spawn_local(async move {
            let initialized = linux_backend
                .initialize_window(&ui, show_on_start, instance_guard)
                .await;
            if initialized.is_err() {
                let _ = slint::quit_event_loop();
            } else if should_auto_relaunch_admin {
                ctrl.relaunch_as_admin_with_scan(auto_relaunch_scan);
            }
            result.set(Some(initialized));
        })?;
    }

    slint::run_event_loop_until_quit()?;
    #[cfg(target_os = "linux")]
    {
        // 先释放主窗口与托盘句柄使 X11 窗口彻底销毁，再放行接管中的提权新实例。
        drop(app);
        drop(ipc_quit_done_tx);
        if let Some(result) = startup_result.take() {
            result?;
        }
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct StartupArgs {
    start_minimized: bool,
    is_elevated_relaunch: bool,
    scan_path: Option<String>,
}

/// 标准化从命令行或资源管理器右键（`"%1"` / `"%V"`）传入的路径，
/// 兼容盘符根目录 `E:\` 在 Windows 参数拆分时尾部反斜杠转义引号产生 `E:"` 的情况。
fn normalize_cli_scan_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{trimmed}\\"));
    }
    Some(trimmed.to_string())
}

// 在提权或转交给已有实例之前按调用方的工作目录解析，不要求目标已经存在。
fn absolute_scan_path(path: &str) -> std::io::Result<String> {
    Ok(std::path::absolute(path)?.display().to_string())
}

fn parse_startup_args(args: &[String]) -> StartupArgs {
    let mut parsed = StartupArgs::default();
    let mut idx = 1;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "--minimized" => parsed.start_minimized = true,
            "--elevated-relaunch" => parsed.is_elevated_relaunch = true,
            "--scan" => {
                if let Some(next) = args.get(idx + 1) {
                    parsed.scan_path = normalize_cli_scan_path(next);
                    idx += 1;
                }
            }
            other if other.starts_with("--scan=") => {
                parsed.scan_path = normalize_cli_scan_path(&other["--scan=".len()..]);
            }
            other if !other.starts_with('-') && parsed.scan_path.is_none() => {
                parsed.scan_path = normalize_cli_scan_path(other);
            }
            _ => {}
        }
        idx += 1;
    }
    parsed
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
    pub fn acquire_or_wake(wait_for_previous: bool, scan_path: Option<&str>) -> InstanceStatus {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::time::Duration;
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LPARAM, WPARAM};
        use windows::Win32::System::DataExchange::COPYDATASTRUCT;
        use windows::Win32::System::Threading::CreateMutexW;
        use windows::Win32::UI::WindowsAndMessaging::{
            FindWindowW, PostMessageW, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_APP, WM_COPYDATA,
        };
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
                if let Some(path) = scan_path {
                    let bytes = path.as_bytes();
                    let cds = COPYDATASTRUCT {
                        dwData: crate::tray::COPYDATA_SCAN_MAGIC,
                        cbData: bytes.len() as u32,
                        lpData: bytes.as_ptr() as *mut std::ffi::c_void,
                    };
                    unsafe {
                        let _ = SendMessageTimeoutW(
                            hwnd,
                            WM_COPYDATA,
                            WPARAM(0),
                            LPARAM((&cds as *const COPYDATASTRUCT) as isize),
                            SMTO_ABORTIFHUNG,
                            2000,
                            None,
                        );
                    }
                } else {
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
    use std::os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::{UnixListener, UnixStream},
    };
    #[cfg(target_os = "linux")]
    use std::{
        io::{self, Write},
        path::{Path, PathBuf},
    };

    #[cfg(target_os = "linux")]
    pub struct Guard {
        path: PathBuf,
        listener: UnixListener,
        identity: (u64, u64),
        replace: Option<PathBuf>,
    }

    #[cfg(target_os = "linux")]
    fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() {
            return Err(io::Error::other("单实例监听路径已被其他文件占用"));
        }
        Ok((metadata.dev(), metadata.ino()))
    }

    #[cfg(target_os = "linux")]
    fn fix_elevated_socket_permissions(path: &Path) {
        if !crate::system::is_elevated() {
            return;
        }
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let target_owner = path
            .parent()
            .and_then(|dir| std::fs::metadata(dir).ok())
            .filter(|meta| meta.uid() > 0)
            .map(|meta| (meta.uid(), meta.gid()))
            .or_else(|| crate::system::linux_session_uid().map(|uid| (uid, uid)));

        if let Some((uid, gid)) = target_owner
            && let Ok(c_path) = CString::new(path.as_os_str().as_bytes())
        {
            // 将 root 提权实例创建的监听套接字归属交给原桌面用户并设为 0600：
            // root 仍可通过 CAP_DAC_OVERRIDE 访问，普通用户可正常唤醒提权实例，
            // 且进程意外退出后 connect 会正常返回 ConnectionRefused 而不会永久 PermissionDenied 锁死。
            unsafe {
                let _ = libc::chown(c_path.as_ptr(), uid, gid);
            }
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn unix_socket_inode_in_proc_table(table: &str, inode: u64) -> bool {
        table
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().nth(6)?.parse::<u64>().ok())
            .any(|entry| entry == inode)
    }

    #[cfg(target_os = "linux")]
    fn is_unix_socket_inode_stale(inode: u64) -> bool {
        std::fs::read_to_string("/proc/net/unix")
            .map(|table| !unix_socket_inode_in_proc_table(&table, inode))
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    impl Guard {
        fn bind(path: PathBuf, replace: Option<PathBuf>) -> io::Result<Self> {
            let listener = UnixListener::bind(&path)?;
            fix_elevated_socket_permissions(&path);
            let identity = socket_identity(&path)?;
            Ok(Self {
                path,
                listener,
                identity,
                replace,
            })
        }

        pub fn activate(&mut self) -> io::Result<()> {
            self.activate_with_wait(Some(std::time::Duration::from_millis(500)))
        }

        fn activate_with_wait(
            &mut self,
            wait_timeout: Option<std::time::Duration>,
        ) -> io::Result<()> {
            let Some(path) = self.replace.take() else {
                return Ok(());
            };
            let previous = match socket_identity(&path) {
                Ok(_) => match UnixStream::connect(&path) {
                    Ok(stream) => Some(stream),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                        ) =>
                    {
                        None
                    }
                    Err(e) => return Err(e),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            // 同目录原子替换，旧实例退出时按文件标识清理，不能误删新监听。
            std::fs::rename(&self.path, &path)?;
            self.path = path;
            if let Some(mut stream) = previous {
                if let Err(err) = stream.write_all(b"QUIT\n") {
                    // 新监听已经生效，旧进程提前退出也不能让新实例跟着退出。
                    tracing::warn!("已接管单实例监听，通知旧实例退出失败，{err}");
                } else if let Some(timeout) = wait_timeout {
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let _ = stream.set_read_timeout(Some(timeout));
                    let mut ack = [0u8; 16];
                    let _ = std::io::Read::read(&mut stream, &mut ack);
                    // 留出极短窗口让 KWin/deepin-kwin 处理完旧窗口的 Unmap/Destroy 事件
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
            }
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Guard {
        fn drop(&mut self) {
            if socket_identity(&self.path).ok() == Some(self.identity) {
                let _ = std::fs::remove_file(&self.path);
            }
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
    pub fn acquire_or_wake(
        replace_previous: bool,
        scan_path: Option<&str>,
    ) -> io::Result<InstanceStatus> {
        if replace_previous && crate::system::is_elevated() {
            let path = std::env::var_os("UNHOLD_REPLACE_SOCK")
                .map(PathBuf::from)
                .filter(|p| p.file_name().is_some_and(|name| name == "unhold.sock"))
                .unwrap_or_else(socket_path);
            let temporary = path.with_file_name(format!("unhold-{}.sock", std::process::id()));
            return Guard::bind(temporary, Some(path)).map(InstanceStatus::Primary);
        }

        let path = socket_path();
        match UnixStream::connect(&path) {
            Ok(mut stream) => {
                if let Some(target) = scan_path {
                    stream.write_all(format!("SCAN {target}\n").as_bytes())?;
                } else {
                    stream.write_all(b"SHOW\n")?;
                }
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(800)));
                let mut ack = [0u8; 16];
                let _ = std::io::Read::read(&mut stream, &mut ack);
                return Ok(InstanceStatus::AlreadyRunning);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                socket_identity(&path)?;
                std::fs::remove_file(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                // 旧版提权实例若异常退出，会残留 root:root 0755 的 unhold.sock，
                // 普通用户 connect 会收到 PermissionDenied 而非 ConnectionRefused；
                // 通过 /proc/net/unix 核实已无监听进程后自动清理，彻底避免“再也打不开”。
                let (_, inode) = socket_identity(&path)?;
                if is_unix_socket_inode_stale(inode) {
                    std::fs::remove_file(&path)?;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "已有以管理员身份运行的 unhold 实例，且当前用户无权连接其监听套接字",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
        Guard::bind(path, None).map(InstanceStatus::Primary)
    }

    #[cfg(target_os = "linux")]
    pub fn start_linux_ipc_listener<F, S, Q>(
        guard: &Guard,
        on_wake: F,
        on_scan: S,
        on_quit: Q,
    ) -> io::Result<()>
    where
        F: Fn() + Send + 'static,
        S: Fn(String) + Send + 'static,
        Q: Fn() + Send + 'static,
    {
        use std::io::Read;
        let listener = guard.listener.try_clone()?;
        std::thread::Builder::new()
            .name("unhold-ipc-linux".into())
            .spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let mut buf = String::new();
                    let _ = stream.read_to_string(&mut buf);
                    let trimmed = buf.trim();
                    if trimmed == "QUIT" {
                        on_quit();
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                        break;
                    } else if let Some(rest) = trimmed.strip_prefix("SCAN ") {
                        let target = rest.trim();
                        if !target.is_empty() {
                            on_scan(target.to_string());
                        } else {
                            on_wake();
                        }
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    } else {
                        on_wake();
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    }
                }
            })?;
        Ok(())
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn relaunch_only_replaces_the_listener_after_the_window_is_ready() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("unhold-ipc-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("active.sock");
        let temporary = dir.join("pending.sock");
        let old = Guard::bind(path.clone(), None).unwrap();
        old.listener.set_nonblocking(true).unwrap();

        // 模拟 AppWindow::new 或 show 返回错误，退出时只清理临时监听。
        drop(Guard::bind(temporary.clone(), Some(path.clone())).unwrap());
        assert_eq!(socket_identity(&path).unwrap(), old.identity);
        assert_eq!(
            old.listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut new = Guard::bind(temporary, Some(path.clone())).unwrap();
        new.activate_with_wait(None).unwrap();
        let (mut stream, _) = old.listener.accept().unwrap();
        let mut message = String::new();
        stream.read_to_string(&mut message).unwrap();
        assert_eq!(message, "QUIT\n");
        drop(old);
        assert_eq!(socket_identity(&path).unwrap(), new.identity);
        assert!(UnixStream::connect(&path).is_ok());
        drop(new);
        // 等待提权期间，旧进程也可能已经自行退出。
        let mut standalone = Guard::bind(dir.join("pending.sock"), Some(path.clone())).unwrap();
        standalone.activate().unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        drop(standalone);
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub struct Guard;

    #[cfg(not(any(windows, target_os = "linux")))]
    pub fn acquire_or_wake(_wait_for_previous: bool, _scan_path: Option<&str>) -> InstanceStatus {
        InstanceStatus::Primary(Guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_scan_target_is_resolved_by_sender() {
        let full = absolute_scan_path("未创建 文件.txt").unwrap();
        assert_eq!(
            std::path::Path::new(&full),
            std::env::current_dir().unwrap().join("未创建 文件.txt")
        );
        assert_eq!(absolute_scan_path(&full).unwrap(), full);
    }

    #[test]
    fn portable_error_log_dir_prefers_package_root_when_run_sh_exists() {
        let root = std::env::temp_dir().join(format!("unhold-logdir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("unhold");

        // 未包含 run.sh 时落在可执行文件所在目录
        assert_eq!(portable_error_log_dir(&exe).as_deref(), Some(bin_dir.as_path()));

        // Linux 便携包结构 `<app>/bin/unhold` + `<app>/run.sh` 时落在便携包根目录 `<app>`
        std::fs::write(root.join("run.sh"), "#!/usr/bin/env bash\n").unwrap();
        assert_eq!(portable_error_log_dir(&exe).as_deref(), Some(root.as_path()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proc_net_unix_detects_live_vs_stale_socket_inodes() {
        let sample = "\
Num       RefCount Protocol Flags    Type St Inode Path\n\
ffff888100001000: 00000002 00000000 00010000 0001 01 412345 /run/user/1000/unhold.sock\n\
ffff888100002000: 00000003 00000000 00000000 0001 03 987654\n";
        assert!(single_instance::unix_socket_inode_in_proc_table(
            sample, 412345
        ));
        assert!(single_instance::unix_socket_inode_in_proc_table(
            sample, 987654
        ));
        assert!(!single_instance::unix_socket_inode_in_proc_table(
            sample, 999999
        ));
        assert!(!single_instance::unix_socket_inode_in_proc_table("", 412345));
    }

    #[test]
    fn parses_scan_flag_and_normalizes_explorer_drive_root_quote() {
        let args = vec![
            "unhold.exe".into(),
            "--scan".into(),
            "E:\"".into(),
            "--minimized".into(),
        ];
        let parsed = parse_startup_args(&args);
        assert!(parsed.start_minimized);
        assert_eq!(parsed.scan_path.as_deref(), Some(r"E:\"));

        let args2 = vec!["unhold.exe".into(), r"--scan=C:\My Docs\a.docx".into()];
        assert_eq!(
            parse_startup_args(&args2).scan_path.as_deref(),
            Some(r"C:\My Docs\a.docx")
        );

        let args3 = vec!["unhold.exe".into(), r"D:\temp\lock.bin".into()];
        assert_eq!(
            parse_startup_args(&args3).scan_path.as_deref(),
            Some(r"D:\temp\lock.bin")
        );
    }
}
