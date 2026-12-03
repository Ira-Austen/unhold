use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub enum TrayCommand {
    ShowMain,
    ShowFileUnlock,
    EjectDevice(String),
    RelaunchAsAdmin,
    Quit,
}

#[derive(Clone)]
pub struct TrayHandle {
    devices: Arc<Mutex<Vec<(String, String)>>>,
    #[cfg(windows)]
    hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
    #[cfg(target_os = "linux")]
    ksni_handle: Option<ksni::blocking::Handle<linux_impl::UnholdKsniTray>>,
}

impl TrayHandle {
    pub fn update_devices(&self, list: Vec<(String, String)>) {
        if let Ok(mut guard) = self.devices.lock() {
            *guard = list;
        }
        #[cfg(target_os = "linux")]
        if let Some(ref h) = self.ksni_handle {
            let _ = h.update(|_| {});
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
    let devices: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));

    #[cfg(windows)]
    {
        let hwnd_raw = Arc::new(std::sync::atomic::AtomicIsize::new(0));
        windows_impl::spawn(Arc::clone(&devices), Arc::clone(&hwnd_raw), on_command);
        TrayHandle { devices, hwnd_raw }
    }

    #[cfg(target_os = "linux")]
    {
        let ksni_handle = linux_impl::spawn(Arc::clone(&devices), on_command);
        TrayHandle {
            devices,
            ksni_handle,
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = on_command;
        TrayHandle { devices }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;
    use std::thread;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING,
        NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, RegisterClassW,
        SetForegroundWindow, TrackPopupMenu, TranslateMessage, IDI_APPLICATION, MF_GRAYED,
        MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
        WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    pub const WM_WAKE_EXISTING: u32 = WM_APP + 10;
    const CMD_SHOW_MAIN: usize = 1001;
    const CMD_SHOW_FILE: usize = 1002;
    const CMD_QUIT: usize = 1003;
    const CMD_RELAUNCH_ADMIN: usize = 1004;
    const CMD_DEVICE_BASE: usize = 2000;

    struct TrayGlobalState {
        devices: Arc<Mutex<Vec<(String, String)>>>,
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
                            if let Ok(devs) = st.devices.lock() {
                                if let Some((dev_id, _)) = devs.get(idx) {
                                    (st.callback)(TrayCommand::EjectDevice(dev_id.clone()));
                                }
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

        if let Some(st) = STATE.get() {
            if let Ok(devs) = st.devices.lock() {
                if devs.is_empty() {
                    let label = wide("暂无可移动存储设备");
                    unsafe {
                        let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, PCWSTR(label.as_ptr()));
                    }
                } else {
                    for (idx, (_, name)) in devs.iter().enumerate() {
                        let label = wide(format!("安全弹出：{name}"));
                        unsafe {
                            let _ = AppendMenuW(
                                hmenu,
                                MF_STRING,
                                CMD_DEVICE_BASE + idx,
                                PCWSTR(label.as_ptr()),
                            );
                        }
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
        devices: Arc<Mutex<Vec<(String, String)>>>,
        hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
        cb: F,
    ) {
        let _ = STATE.set(TrayGlobalState {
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
                hwnd_raw.store(hwnd.0 as isize, std::sync::atomic::Ordering::Relaxed);

                let icon = LoadIconW(Some(hinstance.into()), PCWSTR(1usize as *const u16))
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
                let _ = Shell_NotifyIconW(NIM_ADD, &nid);

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use ksni::blocking::TrayMethods;

    pub struct UnholdKsniTray {
        devices: Arc<Mutex<Vec<(String, String)>>>,
        callback: Arc<dyn Fn(TrayCommand) + Send + Sync>,
    }

    impl ksni::Tray for UnholdKsniTray {
        fn id(&self) -> String {
            "unhold".into()
        }

        fn title(&self) -> String {
            "unhold（松手）".into()
        }

        fn icon_name(&self) -> String {
            "drive-removable-media".into()
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            (self.callback)(TrayCommand::ShowMain);
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            let mut items: Vec<ksni::MenuItem<Self>> = Vec::new();
            if let Ok(devs) = self.devices.lock() {
                if devs.is_empty() {
                    items.push(
                        ksni::menu::StandardItem {
                            label: "暂无可移动存储设备".into(),
                            enabled: false,
                            ..Default::default()
                        }
                        .into(),
                    );
                } else {
                    for (id, name) in devs.iter() {
                        let id_clone = id.clone();
                        items.push(
                            ksni::menu::StandardItem {
                                label: format!("安全弹出：{name}"),
                                activate: Box::new(move |this: &mut Self| {
                                    (this.callback)(TrayCommand::EjectDevice(id_clone.clone()));
                                }),
                                ..Default::default()
                            }
                            .into(),
                        );
                    }
                }
            }

            items.push(ksni::MenuItem::Separator);
            items.push(
                ksni::menu::StandardItem {
                    label: "打开主窗口".into(),
                    activate: Box::new(|this: &mut Self| {
                        (this.callback)(TrayCommand::ShowMain);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                ksni::menu::StandardItem {
                    label: "文件解锁".into(),
                    activate: Box::new(|this: &mut Self| {
                        (this.callback)(TrayCommand::ShowFileUnlock);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            if !crate::system::is_elevated() && crate::system::supports_admin_relaunch() {
                items.push(
                    ksni::menu::StandardItem {
                        label: "以管理员身份重启".into(),
                        activate: Box::new(|this: &mut Self| {
                            (this.callback)(TrayCommand::RelaunchAsAdmin);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(ksni::MenuItem::Separator);
            items.push(
                ksni::menu::StandardItem {
                    label: "退出".into(),
                    activate: Box::new(|this: &mut Self| {
                        (this.callback)(TrayCommand::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items
        }
    }

    pub fn spawn<F: Fn(TrayCommand) + Send + Sync + 'static>(
        devices: Arc<Mutex<Vec<(String, String)>>>,
        cb: F,
    ) -> Option<ksni::blocking::Handle<UnholdKsniTray>> {
        let tray = UnholdKsniTray {
            devices,
            callback: Arc::new(cb),
        };
        tray.spawn().ok()
    }
}
