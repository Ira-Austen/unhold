use std::sync::{Arc, Mutex};

type TrayDevices = Arc<Mutex<Vec<TrayDevice>>>;

#[cfg(any(target_os = "linux", test))]
mod popup;
#[cfg(target_os = "linux")]
mod ukui;
#[cfg(target_os = "linux")]
pub(crate) use popup::{creating_tray_menu, hide as hide_menu};

#[cfg(any(target_os = "linux", test))]
type Callback = Arc<dyn Fn(TrayCommand) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayDevice {
    pub label: String,
    pub command: Option<TrayCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    ShowMain,
    ShowFileUnlock,
    #[cfg_attr(not(windows), allow(dead_code))]
    ScanFile(String),
    EjectDevice(String),
    CancelEject(String),
    RelaunchAsAdmin,
    Quit,
}

#[cfg(windows)]
pub const COPYDATA_SCAN_MAGIC: usize = 0x554E_4844; // "UNHD"

#[derive(Clone)]
pub struct TrayHandle {
    devices: TrayDevices,
    available: bool,
    #[cfg(windows)]
    hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
    #[cfg(target_os = "linux")]
    ksni_handle: Option<ksni::blocking::Handle<linux_impl::UnholdKsniTray>>,
    #[cfg(target_os = "linux")]
    ukui_handle: Option<ukui::UkuiHandle>,
}

impl TrayHandle {
    /// 当前桌面环境是否已成功挂载系统托盘图标（用于决定关闭窗口时最小化回托盘还是直接退出）
    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn update_devices(&self, list: Vec<TrayDevice>) {
        if let Ok(mut guard) = self.devices.lock() {
            if *guard == list {
                return;
            }
            *guard = list;
        }
        #[cfg(target_os = "linux")]
        if let Some(ref h) = self.ksni_handle {
            let _ = h.update(|_| {});
        }
        #[cfg(target_os = "linux")]
        if let Some(ref h) = self.ukui_handle {
            h.notify_menu_updated();
        }
    }

    /// 发送原生系统托盘通知（安全弹出成功或高危拦截提醒）
    pub fn notify(&self, title: &str, body: &str, is_error: bool) {
        #[cfg(windows)]
        {
            let raw = self.hwnd_raw.load(std::sync::atomic::Ordering::Relaxed);
            if raw != 0 {
                windows_impl::show_balloon(raw, title, body, is_error);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let icon = if is_error {
                "dialog-warning"
            } else {
                "drive-removable-media"
            };
            let _ = std::process::Command::new("notify-send")
                .args(["-i", icon, title, body])
                .spawn();
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (title, body, is_error);
        }
    }
}

pub fn start_tray<F>(on_command: F) -> TrayHandle
where
    F: Fn(TrayCommand) + Send + Sync + 'static,
{
    let devices: TrayDevices = Arc::new(Mutex::new(Vec::new()));

    #[cfg(windows)]
    {
        let hwnd_raw = Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let available =
            windows_impl::spawn(Arc::clone(&devices), Arc::clone(&hwnd_raw), on_command);
        TrayHandle {
            devices,
            available,
            hwnd_raw,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let (ksni_handle, ukui_handle, available) =
            linux_impl::spawn(Arc::clone(&devices), on_command);
        TrayHandle {
            devices,
            available,
            ksni_handle,
            ukui_handle,
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = on_command;
        TrayHandle {
            devices,
            available: false,
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;
    use std::thread;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::DataExchange::COPYDATASTRUCT;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
        NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, IDI_APPLICATION, LoadIconW,
        MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, MSGFLT_ALLOW, RegisterClassW, SetForegroundWindow,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_APP, WM_COMMAND, WM_COPYDATA, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
        WM_RBUTTONUP, WNDCLASSW,
    };
    use windows::core::PCWSTR;

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    pub const WM_WAKE_EXISTING: u32 = WM_APP + 10;
    const CMD_SHOW_MAIN: usize = 1001;
    const CMD_SHOW_FILE: usize = 1002;
    const CMD_QUIT: usize = 1003;
    const CMD_RELAUNCH_ADMIN: usize = 1004;
    const CMD_DEVICE_BASE: usize = 2000;

    struct TrayGlobalState {
        devices: TrayDevices,
        menu: Mutex<Vec<TrayDevice>>,
        callback: Box<dyn Fn(TrayCommand) + Send + Sync>,
    }

    static STATE: OnceLock<TrayGlobalState> = OnceLock::new();

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_WAKE_EXISTING => {
                if let Some(st) = STATE.get() {
                    (st.callback)(TrayCommand::ShowMain);
                }
                return LRESULT(0);
            }
            WM_COPYDATA => {
                let cds = lparam.0 as *const COPYDATASTRUCT;
                if !cds.is_null() {
                    let data = unsafe { &*cds };
                    if data.dwData == COPYDATA_SCAN_MAGIC
                        && !data.lpData.is_null()
                        && data.cbData > 0
                        && data.cbData <= 32 * 1024
                    {
                        let slice = unsafe {
                            std::slice::from_raw_parts(
                                data.lpData.cast::<u8>(),
                                data.cbData as usize,
                            )
                        };
                        if let Ok(path) = std::str::from_utf8(slice) {
                            let path = path.trim();
                            if !path.is_empty()
                                && let Some(st) = STATE.get()
                            {
                                (st.callback)(TrayCommand::ScanFile(path.to_string()));
                            }
                        }
                        return LRESULT(1);
                    }
                }
                return LRESULT(0);
            }
            WM_TRAY_CALLBACK => {
                let evt = lparam.0 as u32;
                if evt == WM_LBUTTONDBLCLK || evt == WM_LBUTTONUP {
                    if let Some(st) = STATE.get() {
                        (st.callback)(TrayCommand::ShowMain);
                    }
                    return LRESULT(0);
                }
                if evt == WM_RBUTTONUP {
                    unsafe { show_context_menu(hwnd) };
                    return LRESULT(0);
                }
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                if let Some(st) = STATE.get() {
                    match id {
                        CMD_SHOW_MAIN => (st.callback)(TrayCommand::ShowMain),
                        CMD_SHOW_FILE => (st.callback)(TrayCommand::ShowFileUnlock),
                        CMD_RELAUNCH_ADMIN => (st.callback)(TrayCommand::RelaunchAsAdmin),
                        CMD_QUIT => (st.callback)(TrayCommand::Quit),
                        n if n >= CMD_DEVICE_BASE => {
                            let idx = n - CMD_DEVICE_BASE;
                            let item = st
                                .menu
                                .lock()
                                .ok()
                                .and_then(|items| items.get(idx)?.command.clone());
                            if let Some(command) = item {
                                (st.callback)(command);
                            }
                        }
                        _ => {}
                    }
                }
                return LRESULT(0);
            }
            WM_DESTROY => {
                let nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: 1,
                    ..Default::default()
                };
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                }
            }
            _ => {}
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };

        if let Some(st) = STATE.get()
            && let Ok(devs) = st.devices.lock()
        {
            *st.menu.lock().unwrap() = devs.clone();
            if devs.is_empty() {
                let label = wide("暂无可移动存储设备");
                unsafe {
                    let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, PCWSTR(label.as_ptr()));
                }
            } else {
                for (idx, device) in devs.iter().enumerate() {
                    let label = wide(&device.label);
                    let flags = if device.command.is_some() {
                        MF_STRING
                    } else {
                        MF_STRING | MF_GRAYED
                    };
                    unsafe {
                        let _ = AppendMenuW(
                            hmenu,
                            flags,
                            CMD_DEVICE_BASE + idx,
                            PCWSTR(label.as_ptr()),
                        );
                    }
                }
            }
        }

        let show_txt = wide("打开主窗口");
        let file_txt = wide("文件解锁");
        let admin_txt = wide("以管理员身份重启");
        let quit_txt = wide("退出");

        unsafe {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_SHOW_MAIN, PCWSTR(show_txt.as_ptr()));
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_SHOW_FILE, PCWSTR(file_txt.as_ptr()));
            if !crate::system::is_elevated() {
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    CMD_RELAUNCH_ADMIN,
                    PCWSTR(admin_txt.as_ptr()),
                );
            }
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_QUIT, PCWSTR(quit_txt.as_ptr()));

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = DestroyMenu(hmenu);
        }
    }

    pub fn show_balloon(hwnd_raw: isize, title: &str, body: &str, is_error: bool) {
        let mut info_title = [0u16; 64];
        let t = wide(title);
        let t_len = t.len().min(info_title.len() - 1);
        info_title[..t_len].copy_from_slice(&t[..t_len]);

        let mut info_body = [0u16; 256];
        let b = wide(body);
        let b_len = b.len().min(info_body.len() - 1);
        info_body[..b_len].copy_from_slice(&b[..b_len]);

        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: HWND(hwnd_raw as *mut std::ffi::c_void),
            uID: 1,
            uFlags: NIF_INFO,
            szInfoTitle: info_title,
            szInfo: info_body,
            dwInfoFlags: if is_error { NIIF_WARNING } else { NIIF_INFO },
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    pub fn spawn<F: Fn(TrayCommand) + Send + Sync + 'static>(
        devices: TrayDevices,
        hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
        cb: F,
    ) -> bool {
        let (ready, rx) = std::sync::mpsc::sync_channel(1);
        let _ = STATE.set(TrayGlobalState {
            menu: Mutex::new(Vec::new()),
            devices,
            callback: Box::new(cb),
        });

        let _ = thread::Builder::new()
            .name("unhold-tray-win".into())
            .spawn(move || unsafe {
                let hinstance = GetModuleHandleW(None).unwrap_or_default();
                let class_name = wide("unhold_wake_window");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(class_name.as_ptr()),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    Some(hinstance.into()),
                    None,
                ) else {
                    return;
                };

                // 允许普通权限资源管理器在主实例提权运行时通过单实例唤醒并传递扫描路径
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_WAKE_EXISTING, MSGFLT_ALLOW, None);
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, None);

                let icon = LoadIconW(
                    Some(hinstance.into()),
                    PCWSTR(std::ptr::without_provenance(1)),
                )
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
                .unwrap_or_default();

                let mut tip = [0u16; 128];
                let tip_src = wide("unhold（松手）— 外置存储安全弹出");
                let copy_len = tip_src.len().min(tip.len());
                tip[..copy_len].copy_from_slice(&tip_src[..copy_len]);

                let nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: 1,
                    uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                    uCallbackMessage: WM_TRAY_CALLBACK,
                    hIcon: icon,
                    szTip: tip,
                    ..Default::default()
                };
                if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
                    return;
                }
                hwnd_raw.store(hwnd.0 as isize, std::sync::atomic::Ordering::Relaxed);
                if ready.send(true).is_err() {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    return;
                }

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
        rx.recv_timeout(std::time::Duration::from_secs(3))
            .unwrap_or(false)
    }
}

/// 本地菜单和 D-Bus 菜单使用同一份快照。None 是分隔线，command 为空的行是禁用项。
#[cfg(any(target_os = "linux", test))]
fn menu_snapshot(devices: &TrayDevices, can_relaunch: bool) -> Vec<Option<TrayDevice>> {
    let mut items = devices.lock().map(|list| list.clone()).unwrap_or_default();
    if items.is_empty() {
        items.push(TrayDevice {
            label: "暂无可移动存储设备".into(),
            command: None,
        });
    }
    let action = |label: &str, command| {
        Some(TrayDevice {
            label: label.into(),
            command: Some(command),
        })
    };
    let mut rows: Vec<_> = items.into_iter().map(Some).collect();
    rows.push(None);
    rows.push(action("打开主窗口", TrayCommand::ShowMain));
    rows.push(action("文件解锁", TrayCommand::ShowFileUnlock));
    if can_relaunch {
        rows.push(action("以管理员身份重启", TrayCommand::RelaunchAsAdmin));
    }
    rows.push(None);
    rows.push(action("退出", TrayCommand::Quit));
    rows
}

#[cfg(any(target_os = "linux", test))]
fn is_ukui_desktop(value: &str) -> bool {
    value
        .split([':', '-', '/', '_'])
        .any(|part| part.eq_ignore_ascii_case("ukui"))
}

/// DBusMenu（`libdbusmenu-qt`）会将单个 `_` 视作 Qt 助记符并吞掉下划线，需转义为 `__`。
#[cfg(any(target_os = "linux", test))]
pub(super) fn escape_dbusmenu_label(label: &str) -> String {
    if label.contains('_') {
        label.replace('_', "__")
    } else {
        label.to_owned()
    }
}

/// SVG 渲染结果已预乘透明度，SNI 与 X11 使用非预乘的 ARGB。
#[cfg(any(target_os = "linux", test))]
fn render_brand_icon_argb(size: u32) -> Vec<u8> {
    crate::system::render_app_icon(size)
        .pixels()
        .iter()
        .flat_map(|pixel| {
            let p = pixel.demultiply();
            [p.alpha(), p.red(), p.green(), p.blue()]
        })
        .collect()
}

/// 生成符合 EWMH `_NET_WM_ICON` 规范的多尺寸 CARDINAL(ARGB32) 序列，供 X11 任务栏（含银河麒麟 UKUI）直接取图。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_net_wm_icon_cardinals(sizes: &[u32]) -> Vec<u32> {
    let total_len: usize = sizes
        .iter()
        .map(|&s| 2usize.saturating_add((s as usize).saturating_mul(s as usize)))
        .sum();
    let mut data = Vec::with_capacity(total_len);
    for &size in sizes {
        if size == 0 {
            continue;
        }
        let argb = render_brand_icon_argb(size);
        data.push(size);
        data.push(size);
        data.extend(
            argb.as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_be_bytes),
        );
    }
    data
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use ksni::blocking::TrayMethods;

    fn brand_ksni_icon(size: u32) -> ksni::Icon {
        ksni::Icon {
            width: size as i32,
            height: size as i32,
            data: render_brand_icon_argb(size),
        }
    }

    fn brand_x11_bgrx(size: u32) -> Vec<u8> {
        // 将预乘的颜色叠加到与品牌图标同色系的深蓝底色上，兼容不支持 alpha 的 XEmbed 容器；
        // 同时避开 UKUI getBlackThemeIcon 的深灰反白阈值 (31±20, 32±20, 34±20)，防止外圈变白边。
        let image = crate::system::render_app_icon(size);
        let mut out = Vec::with_capacity(image.data().len());
        for p in image.pixels() {
            let blend = |color: u8, bg: u16| color + (bg * u16::from(255 - p.alpha()) / 255) as u8;
            out.extend_from_slice(&[
                blend(p.blue(), 0x8a),
                blend(p.green(), 0x3a),
                blend(p.red(), 0x1e),
                0xff,
            ]);
        }
        out
    }

    #[derive(Clone)]
    pub struct UnholdKsniTray {
        devices: TrayDevices,
        callback: Callback,
        icons: Vec<ksni::Icon>,
        icon_theme_path: Option<String>,
    }

    impl UnholdKsniTray {
        pub(super) fn new(
            devices: TrayDevices,
            callback: Callback,
            icon_theme_path: Option<String>,
        ) -> Self {
            Self {
                devices,
                callback,
                icons: [24, 32, 48].into_iter().map(brand_ksni_icon).collect(),
                icon_theme_path,
            }
        }

        pub(super) fn rows(&self) -> Vec<Option<TrayDevice>> {
            menu_snapshot(
                &self.devices,
                !crate::system::is_elevated() && crate::system::supports_admin_relaunch(),
            )
        }

        pub(super) fn dispatch_command(&self, cmd: TrayCommand) {
            (self.callback)(cmd);
        }

        pub(super) fn show_menu(&self, x: i32, y: i32) {
            popup::show(x, y, self.rows(), self.callback.clone());
        }
    }

    impl ksni::Tray for UnholdKsniTray {
        fn id(&self) -> String {
            "unhold".into()
        }

        fn category(&self) -> ksni::Category {
            ksni::Category::ApplicationStatus
        }

        fn status(&self) -> ksni::Status {
            ksni::Status::Active
        }

        fn title(&self) -> String {
            "unhold（松手）".into()
        }

        fn icon_name(&self) -> String {
            // 部分 UKUI 版本收到非空名称就不再读取位图，只在 PNG 可用时提供名称。
            self.icon_theme_path
                .as_ref()
                .map(|_| self.id())
                .unwrap_or_default()
        }

        fn icon_theme_path(&self) -> String {
            self.icon_theme_path.clone().unwrap_or_default()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            self.icons.clone()
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                icon_name: self.icon_name(),
                icon_pixmap: self.icons.first().cloned().into_iter().collect(),
                title: "unhold（松手）".into(),
                description: "外置存储安全弹出与文件解锁".into(),
            }
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            (self.callback)(TrayCommand::ShowMain);
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            self.rows()
                .into_iter()
                .map(|row| {
                    let Some(TrayDevice { label, command }) = row else {
                        return ksni::MenuItem::Separator;
                    };
                    ksni::menu::StandardItem {
                        label: escape_dbusmenu_label(&label),
                        enabled: command.is_some(),
                        activate: Box::new(move |this: &mut Self| {
                            if let Some(cmd) = command.clone() {
                                (this.callback)(cmd);
                            }
                        }),
                        ..Default::default()
                    }
                    .into()
                })
                .collect()
        }
    }

    /// X11 XEmbed 系统托盘兜底（适配旧版 UOS 20 `dde-daemon` TrayManager、精简 X11 桌面、以及 pkexec root 会话）
    fn try_spawn_xembed_tray(tray: UnholdKsniTray) -> bool {
        use x11rb::connection::Connection;
        use x11rb::protocol::Event;
        use x11rb::protocol::xproto::{
            AtomEnum, ClientMessageData, ClientMessageEvent, ConnectionExt as _, CreateGCAux,
            CreateWindowAux, EventMask, ImageFormat, PropMode, WindowClass,
        };
        use x11rb::rust_connection::RustConnection;
        use x11rb::wrapper::ConnectionExt as _;

        let Ok((conn, screen_num)) = RustConnection::connect(None) else {
            return false;
        };
        let Some(screen) = conn.setup().roots.get(screen_num) else {
            return false;
        };
        let root_win = screen.root;
        let root_depth = screen.root_depth;
        let root_visual = screen.root_visual;
        let black_pixel = screen.black_pixel;

        let intern = |name: &str| -> Option<u32> {
            conn.intern_atom(false, name.as_bytes())
                .ok()?
                .reply()
                .ok()
                .map(|r| r.atom)
        };

        let sel_name = format!("_NET_SYSTEM_TRAY_S{screen_num}");
        let (Some(sel_atom), Some(opcode_atom), Some(xembed_info_atom)) = (
            intern(&sel_name),
            intern("_NET_SYSTEM_TRAY_OPCODE"),
            intern("_XEMBED_INFO"),
        ) else {
            return false;
        };

        let tray_owner = match conn
            .get_selection_owner(sel_atom)
            .ok()
            .and_then(|c| c.reply().ok())
        {
            Some(reply) if reply.owner != x11rb::NONE => reply.owner,
            _ => return false,
        };

        let Ok(win) = conn.generate_id() else {
            return false;
        };
        let Ok(gc) = conn.generate_id() else {
            return false;
        };

        let init_size: u16 = 24;
        let win_aux = CreateWindowAux::new()
            .background_pixel(black_pixel)
            .event_mask(
                EventMask::EXPOSURE
                    | EventMask::BUTTON_PRESS
                    | EventMask::BUTTON_RELEASE
                    | EventMask::STRUCTURE_NOTIFY,
            );
        if conn
            .create_window(
                root_depth,
                win,
                root_win,
                0,
                0,
                init_size,
                init_size,
                0,
                WindowClass::INPUT_OUTPUT,
                root_visual,
                &win_aux,
            )
            .is_err()
        {
            return false;
        }

        // 设置 _XEMBED_INFO: version = 0, flags = XEMBED_MAPPED (1)
        let _ = conn.change_property32(
            PropMode::REPLACE,
            win,
            xembed_info_atom,
            xembed_info_atom,
            &[0u32, 1u32],
        );
        let _ = conn.change_property8(
            PropMode::REPLACE,
            win,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            b"unhold\0unhold\0",
        );
        if let (Some(net_wm_name), Some(utf8)) = (intern("_NET_WM_NAME"), intern("UTF8_STRING")) {
            let _ = conn.change_property8(
                PropMode::REPLACE,
                win,
                net_wm_name,
                utf8,
                "unhold（松手）".as_bytes(),
            );
        }

        if conn.create_gc(gc, win, &CreateGCAux::new()).is_err() {
            return false;
        }

        // 向 _NET_SYSTEM_TRAY_S<screen> 拥有者发送 SYSTEM_TRAY_REQUEST_DOCK (0)
        let dock_msg = ClientMessageEvent::new(
            32,
            tray_owner,
            opcode_atom,
            ClientMessageData::from([x11rb::CURRENT_TIME, 0u32, win, 0u32, 0u32]),
        );
        if conn
            .send_event(false, tray_owner, EventMask::NO_EVENT, dock_msg)
            .is_err()
        {
            return false;
        }
        if conn.flush().is_err() {
            return false;
        }

        std::thread::Builder::new()
            .name("unhold-tray-xembed".into())
            .spawn(move || {
                let mut cur_w: u16 = init_size;
                let mut cur_h: u16 = init_size;
                let draw = |c: &RustConnection, w: u16, h: u16| {
                    let side = w.min(h).clamp(16, 64);
                    let pixels = brand_x11_bgrx(side as u32);
                    let ox = ((w.saturating_sub(side)) / 2) as i16;
                    let oy = ((h.saturating_sub(side)) / 2) as i16;
                    let _ = c.put_image(
                        ImageFormat::Z_PIXMAP,
                        win,
                        gc,
                        side,
                        side,
                        ox,
                        oy,
                        0,
                        root_depth,
                        &pixels,
                    );
                    let _ = c.flush();
                };

                while let Ok(event) = conn.wait_for_event() {
                    match event {
                        Event::Expose(_) => draw(&conn, cur_w, cur_h),
                        Event::ConfigureNotify(ev) => {
                            if ev.width > 0 && ev.height > 0 {
                                cur_w = ev.width;
                                cur_h = ev.height;
                                draw(&conn, cur_w, cur_h);
                            }
                        }
                        Event::ButtonRelease(ev) => match ev.detail {
                            1 => (tray.callback)(TrayCommand::ShowMain),
                            3 => tray.show_menu(ev.root_x.into(), ev.root_y.into()),
                            _ => {}
                        },
                        Event::DestroyNotify(ev) if ev.window == win => break,
                        _ => {}
                    }
                }
            })
            .is_ok()
    }

    pub fn spawn<F: Fn(TrayCommand) + Send + Sync + 'static>(
        devices: TrayDevices,
        cb: F,
    ) -> (
        Option<ksni::blocking::Handle<UnholdKsniTray>>,
        Option<ukui::UkuiHandle>,
        bool,
    ) {
        let tray = UnholdKsniTray::new(
            devices,
            Arc::new(cb),
            crate::system::ensure_linux_desktop_icon(),
        );

        // UKUI（银河麒麟 UKUI 3.0 / 3.1 / 4.x）优先走原生 DBusMenu + ContextMenu 双兼容实现：
        // 由 ukui-panel 原生渲染并精准锚定右键菜单（彻底规避 Wayland/X11 自绘菜单飘屏），
        // 提权（root）下也会以原桌面用户 UID 拨号连接用户态 D-Bus，避免退化到 XEmbed。
        let is_ukui = [
            "XDG_CURRENT_DESKTOP",
            "XDG_SESSION_DESKTOP",
            "DESKTOP_SESSION",
        ]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .any(|value| is_ukui_desktop(&value));
        if is_ukui {
            match ukui::register(tray.clone()) {
                Ok(handle) => return (None, Some(handle), true),
                Err(err) => tracing::warn!("UKUI 托盘注册失败，回退至标准 SNI，{err}"),
            }
        }

        // 1. 优先尝试标准 StatusNotifierItem (SNI)
        match tray.clone().spawn() {
            Ok(handle) => return (Some(handle), None, true),
            Err(ksni::Error::WontShow) => {
                // 部分 UOS / 麒麟桌面 StatusNotifierWatcher 存在但 IsStatusNotifierHostRegistered 返回 false，
                // 强制启用 assume_sni_available 注册，避免误判无托盘
                tracing::info!("SNI Watcher 报告无 Host，尝试 assume_sni_available 重试");
                if let Ok(handle) = tray.clone().assume_sni_available(true).spawn() {
                    return (Some(handle), None, true);
                }
            }
            Err(err) => {
                tracing::warn!("Linux SNI 托盘注册失败 ({err})");
            }
        }

        // 1.5 非 UKUI 桌面（如 UOS）提权运行时 ksni 会因 EUID=0 无法认证会话总线，
        // 优先尝试以原会话用户 UID 拨号的标准 SNI + DBusMenu 服务，避免退化为 XEmbed。
        if !is_ukui && crate::system::is_elevated() {
            match ukui::register(tray.clone()) {
                Ok(handle) => return (None, Some(handle), true),
                Err(err) => tracing::warn!("提权会话总线 SNI 注册失败，尝试 XEmbed 兜底，{err}"),
            }
        }

        // 2. 自动兜底：X11 XEmbed (_NET_SYSTEM_TRAY_S0)，兼容旧版 UOS 20 与 pkexec root 会话
        if try_spawn_xembed_tray(tray) {
            tracing::info!("已启用 X11 XEmbed 系统托盘兜底");
            return (None, None, true);
        }

        tracing::warn!("未检测到可用的系统托盘宿主（关闭窗口将直接退出程序）");
        (None, None, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ukui_menu_is_only_used_for_ukui_desktops() {
        for desktop in [
            "UKUI",
            "ukui-wayland",
            "Kylin:UKUI",
            "/usr/share/xsessions/ukui",
        ] {
            assert!(is_ukui_desktop(desktop));
        }
        for desktop in ["", "KDE", "GNOME:GNOME", "notukui"] {
            assert!(!is_ukui_desktop(desktop));
        }
    }

    #[test]
    fn empty_menu_disables_devices_and_limits_admin_action() {
        let devices = TrayDevices::default();
        let rows = menu_snapshot(&devices, false);
        assert_eq!(rows[0].as_ref().unwrap().command, None);
        assert!(rows[1].is_none());
        let actions = |rows: Vec<Option<TrayDevice>>| {
            rows.into_iter()
                .flatten()
                .filter_map(|row| row.command)
                .collect::<Vec<_>>()
        };
        use TrayCommand::*;
        assert_eq!(actions(rows), [ShowMain, ShowFileUnlock, Quit]);
        assert_eq!(
            actions(menu_snapshot(&devices, true)),
            [ShowMain, ShowFileUnlock, RelaunchAsAdmin, Quit]
        );
    }

    #[test]
    fn dbusmenu_label_escapes_underscores_for_libdbusmenu_qt() {
        assert_eq!(escape_dbusmenu_label("弹出 USB_DISK_01"), "弹出 USB__DISK__01");
        assert_eq!(escape_dbusmenu_label("打开主窗口"), "打开主窗口");
    }

    #[test]
    fn tray_icon_uses_svg_colors_in_network_argb_order() {
        let argb = render_brand_icon_argb(32);
        assert_eq!(argb.len(), 32 * 32 * 4);

        // 四角圆角外区域应保持透明
        assert_eq!(argb[0], 0);
        // 图标中心（弹出三角形区域）应为不透明白色
        let center = (16 * 32 + 16) * 4;
        assert_eq!(&argb[center..center + 4], &[0xff, 0xff, 0xff, 0xff]);
        let bar = (22 * 32 + 16) * 4;
        assert_eq!(&argb[bar..bar + 4], &[0xff, 0x93, 0xc5, 0xfd]);
    }

    #[test]
    fn build_net_wm_icon_cardinals_encodes_multi_size_argb32() {
        let data = build_net_wm_icon_cardinals(&[16, 32]);
        let expected_len = (2 + 16 * 16) + (2 + 32 * 32);
        assert_eq!(data.len(), expected_len);

        // 第一组头部为 16x16
        assert_eq!(data[0], 16);
        assert_eq!(data[1], 16);
        // 第二组紧随其后，头部为 32x32
        let second_offset = 2 + 16 * 16;
        assert_eq!(data[second_offset], 32);
        assert_eq!(data[second_offset + 1], 32);

        // 校验 32x32 中心像素编码为 ARGB32 白色 (0xFFFF_FFFF)
        let center_pixel = data[second_offset + 2 + (16 * 32 + 16)];
        assert_eq!(center_pixel, 0xffff_ffff);
        assert_eq!(data[second_offset + 2 + 22 * 32 + 16], 0xff93_c5fd);
        // 校验 32x32 左上角透明像素编码为 0
        assert_eq!(data[second_offset + 2], 0);
    }
}
