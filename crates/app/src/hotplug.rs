use std::thread;

/// 启动零轮询事件驱动热插拔后台监听线程：
/// - Windows: 隐藏窗口监听 WM_DEVICECHANGE (DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE)
/// - Linux: 订阅 UDisks2 ObjectManager 的 InterfacesAdded / InterfacesRemoved D-Bus 信号
pub fn start_hotplug_listener<F>(on_device_changed: F)
where
    F: Fn() + Send + Sync + 'static,
{
    #[cfg(windows)]
    {
        windows_impl::spawn(on_device_changed);
    }

    #[cfg(target_os = "linux")]
    {
        linux_impl::spawn(on_device_changed);
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = on_device_changed;
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW,
        TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_DEVICECHANGE, WNDCLASSW,
    };
    use windows::core::PCWSTR;

    const DBT_DEVICEARRIVAL: usize = 0x8000;
    const DBT_DEVICEREMOVECOMPLETE: usize = 0x8004;
    const DBT_DEVNODES_CHANGED: usize = 0x0007;

    static CALLBACK: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_DEVICECHANGE
            && matches!(
                wparam.0,
                DBT_DEVICEARRIVAL | DBT_DEVICEREMOVECOMPLETE | DBT_DEVNODES_CHANGED
            )
            && let Some(cb) = CALLBACK.get()
        {
            cb();
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn spawn<F: Fn() + Send + Sync + 'static>(cb: F) {
        let _ = CALLBACK.set(Box::new(cb));
        let _ = thread::Builder::new()
            .name("unhold-hotplug-win".into())
            .spawn(|| unsafe {
                let hinstance = GetModuleHandleW(None).unwrap_or_default();
                let class_name = wide("unhold_hotplug_listener_wnd");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                RegisterClassW(&wc);

                // 注意：WM_DEVICECHANGE 需要顶级隐藏窗口（HWND_MESSAGE 窗口不接收广播的 WM_DEVICECHANGE）
                let _hwnd = CreateWindowExW(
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
                );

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
    use std::collections::HashMap;
    use zbus::MatchRule;
    use zbus::blocking::{Connection, MessageIterator};
    use zbus::zvariant::OwnedValue;

    pub fn spawn<F: Fn() + Send + Sync + 'static>(cb: F) {
        let _ = thread::Builder::new()
            .name("unhold-hotplug-linux".into())
            .spawn(move || {
                let Ok(conn) = Connection::system() else {
                    tracing::warn!("无法连接系统 D-Bus，Linux 热插拔监听未启动");
                    return;
                };
                // 同时监听 UDisks2 的增删对象与属性变更（如外置盘插入后桌面自动挂载导致的 MountPoints 更新）
                let rule = MatchRule::builder()
                    .msg_type(zbus::message::Type::Signal)
                    .sender("org.freedesktop.UDisks2")
                    .map(|b| b.build());

                let Ok(rule) = rule else {
                    return;
                };

                let Ok(iter) = MessageIterator::for_match_rule(rule, &conn, None) else {
                    return;
                };

                for msg in iter.flatten() {
                    let header = msg.header();
                    let Some(member) = header.member() else {
                        continue;
                    };
                    let member_name = member.as_str();
                    let iface_name = header.interface().map(|i| i.as_str()).unwrap_or("");

                    let should_refresh = if iface_name == "org.freedesktop.DBus.ObjectManager" {
                        member_name == "InterfacesAdded" || member_name == "InterfacesRemoved"
                    } else if iface_name == "org.freedesktop.DBus.Properties"
                        && member_name == "PropertiesChanged"
                    {
                        msg.body()
                            .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
                            .is_ok_and(|(target_iface, changed, invalidated)| {
                                (target_iface == "org.freedesktop.UDisks2.Filesystem"
                                    && (changed.contains_key("MountPoints")
                                        || invalidated.iter().any(|k| k == "MountPoints")))
                                    || (target_iface == "org.freedesktop.UDisks2.Drive"
                                        && (changed.contains_key("MediaAvailable")
                                            || changed.contains_key("Size")
                                            || invalidated
                                                .iter()
                                                .any(|k| k == "MediaAvailable" || k == "Size")))
                            })
                    } else {
                        false
                    };

                    if should_refresh {
                        cb();
                    }
                }
            });
    }
}
