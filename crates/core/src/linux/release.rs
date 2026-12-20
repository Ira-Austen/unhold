use crate::linux_parsers::{
    parse_proc_stat_is_dead_or_zombie, parse_proc_stat_start_time, window_title_matches_paths,
};
use crate::model::{LockEntry, ReleaseAction, UnholdError};
use std::thread;
use std::time::{Duration, Instant};

fn verify_process(entry: &LockEntry) -> Result<(), UnholdError> {
    let started = std::fs::read_to_string(format!("/proc/{}/stat", entry.pid))
        .ok()
        .as_deref()
        .and_then(parse_proc_stat_start_time);
    if started.is_none() || started != entry.started_at {
        return Err(UnholdError::NotFound("进程身份已变化，请重新扫描".into()));
    }
    Ok(())
}

pub fn release_entry(entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
    verify_process(entry)?;
    if action == ReleaseAction::CloseExplorerWindow {
        if !crate::risk::is_explorer_process(&entry.name) {
            return Err(UnholdError::Unsupported("目标不是文件管理器".into()));
        }
        return request_windows(entry, WindowRequest::CloseExplorer);
    }

    if entry.is_system_critical || crate::risk::is_explorer_process(&entry.name) {
        return Err(UnholdError::PermissionDenied(format!(
            "请手动处理系统进程或文件管理器 {} (PID {})",
            entry.name, entry.pid
        )));
    }

    match action {
        ReleaseAction::CloseExplorerWindow => unreachable!(),
        ReleaseAction::GracefulClose if crate::office::app_name(entry).is_some() => {
            request_windows(entry, WindowRequest::CloseOffice)
        }
        ReleaseAction::GracefulClose => {
            send_signal(entry.pid, libc::SIGTERM)?;
            wait_for_exit(entry.pid, entry.started_at, Duration::from_millis(1500))
        }
        ReleaseAction::CloseHandleOnly => Err(UnholdError::Unsupported(
            "Linux 平台不支持安全跨进程关闭单个 fd，请使用优雅退出 (graceful)".into(),
        )),
        ReleaseAction::ForceTerminate => {
            send_signal(entry.pid, libc::SIGKILL)?;
            wait_for_exit(entry.pid, entry.started_at, Duration::from_millis(500))
        }
    }
}

pub(crate) fn focus_office_window(entry: &LockEntry) -> Result<(), UnholdError> {
    verify_process(entry)?;
    request_windows(entry, WindowRequest::FocusOffice)
}

enum WindowRequest {
    CloseExplorer,
    FocusOffice,
    CloseOffice,
}

fn request_windows(entry: &LockEntry, request: WindowRequest) -> Result<(), UnholdError> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{
        AtomEnum, ClientMessageData, ClientMessageEvent, ConnectionExt, EventMask,
    };

    if matches!(request, WindowRequest::CloseExplorer) && entry.locked_paths.is_empty() {
        return Err(UnholdError::Busy {
            message: "未定位到文件管理器占用路径，请手动关闭对应窗口".into(),
            scan: None,
        });
    }

    let Ok((conn, screen_num)) = x11rb::connect(None) else {
        return Err(UnholdError::Busy {
            message: "当前会话无法连接 X11，请手动切换到目标窗口".into(),
            scan: None,
        });
    };
    let root = conn.setup().roots[screen_num].root;

    let intern = |name: &str| -> Option<u32> {
        conn.intern_atom(false, name.as_bytes())
            .ok()?
            .reply()
            .ok()
            .map(|r| r.atom)
    };

    let (
        Some(atom_client_list),
        Some(atom_wm_pid),
        Some(atom_wm_type),
        Some(atom_normal),
        Some(atom_net_wm_name),
        Some(atom_utf8),
        Some(atom_request),
    ) = (
        intern("_NET_CLIENT_LIST"),
        intern("_NET_WM_PID"),
        intern("_NET_WM_WINDOW_TYPE"),
        intern("_NET_WM_WINDOW_TYPE_NORMAL"),
        intern("_NET_WM_NAME"),
        intern("UTF8_STRING"),
        intern(match request {
            WindowRequest::CloseExplorer => "_NET_CLOSE_WINDOW",
            WindowRequest::CloseOffice => "WM_PROTOCOLS",
            WindowRequest::FocusOffice => "_NET_ACTIVE_WINDOW",
        }),
    )
    else {
        return Err(UnholdError::Busy {
            message: "窗口管理器不支持所需的 EWMH 请求".into(),
            scan: None,
        });
    };

    let list_clients = || -> Result<Vec<u32>, UnholdError> {
        let reply = conn
            .get_property(false, root, atom_client_list, AtomEnum::WINDOW, 0, u32::MAX)
            .map_err(|e| UnholdError::System(format!("请求 X11 窗口列表失败，{e}")))?
            .reply()
            .map_err(|e| UnholdError::System(format!("读取 X11 窗口列表失败，{e}")))?;
        if reply.type_ != u32::from(AtomEnum::WINDOW) || reply.bytes_after != 0 {
            return Err(UnholdError::System("X11 窗口列表缺失或不完整".into()));
        }
        reply
            .value32()
            .map(Iterator::collect)
            .ok_or_else(|| UnholdError::System("X11 窗口列表格式错误".into()))
    };
    let single_value = |win, property, kind: AtomEnum| {
        let reply = conn
            .get_property(false, win, property, kind, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        if reply.type_ != u32::from(kind) || reply.bytes_after != 0 || reply.value_len != 1 {
            return None;
        }
        reply.value32()?.next()
    };

    let mut windows = Vec::new();
    for win in list_clients()? {
        if single_value(win, atom_wm_pid, AtomEnum::CARDINAL) != Some(entry.pid)
            || single_value(win, atom_wm_type, AtomEnum::ATOM) != Some(atom_normal)
        {
            continue;
        }
        let title = conn
            .get_property(false, win, atom_net_wm_name, atom_utf8, 0, 1024)
            .ok()
            .and_then(|c| c.reply().ok())
            .filter(|r| r.type_ == atom_utf8 && r.format == 8 && r.bytes_after == 0)
            .and_then(|r| String::from_utf8(r.value).ok())
            .unwrap_or_default();
        windows.push((win, title));
    }

    let (matched_windows, data) = match request {
        WindowRequest::FocusOffice => {
            let win = crate::office::select_window(&windows, &entry.locked_paths)
                .ok_or_else(|| UnholdError::NotFound("未能定位唯一的文档窗口".into()))?;
            (vec![win], [2, x11rb::CURRENT_TIME, 0, 0, 0])
        }
        WindowRequest::CloseOffice => {
            let win = crate::office::window_for_close(&windows, &entry.locked_paths)?;
            // 只请求支持正常关窗的编辑器自行处理，避免窗口管理器断开整个客户端。
            let delete = intern("WM_DELETE_WINDOW").ok_or_else(|| {
                UnholdError::Unsupported("当前会话不支持正常关窗，请手动处理".into())
            })?;
            let supported = conn
                .get_property(false, win, atom_request, AtomEnum::ATOM, 0, 256)
                .ok()
                .and_then(|cookie| cookie.reply().ok())
                .is_some_and(|reply| {
                    reply.type_ == u32::from(AtomEnum::ATOM)
                        && reply.bytes_after == 0
                        && reply
                            .value32()
                            .is_some_and(|mut atoms| atoms.any(|a| a == delete))
                });
            if !supported {
                return Err(UnholdError::Unsupported(
                    "无法确认编辑器支持正常关窗，请切换到编辑器手动处理".into(),
                ));
            }
            (vec![win], [delete, x11rb::CURRENT_TIME, 0, 0, 0])
        }
        WindowRequest::CloseExplorer => (
            windows
                .into_iter()
                .filter_map(|(win, title)| {
                    window_title_matches_paths(&title, &entry.locked_paths).then_some(win)
                })
                .collect(),
            [x11rb::CURRENT_TIME, 2, 0, 0, 0],
        ),
    };
    if matched_windows.is_empty() {
        return Err(UnholdError::Busy {
            message: format!(
                "未能定位到浏览该设备的文件管理器窗口（{}），请手动关闭对应窗口",
                entry.name
            ),
            scan: None,
        });
    }

    verify_process(entry)?;
    for &win in &matched_windows {
        if single_value(win, atom_wm_pid, AtomEnum::CARDINAL) != Some(entry.pid) {
            return Err(UnholdError::NotFound("窗口已变化".into()));
        }
        let msg = ClientMessageEvent::new(32, win, atom_request, ClientMessageData::from(data));
        let (destination, mask) = if matches!(request, WindowRequest::CloseOffice) {
            (win, EventMask::NO_EVENT)
        } else {
            (
                root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
            )
        };
        conn.send_event(false, destination, mask, msg)
            .map_err(|e| UnholdError::System(format!("发送 X11 窗口请求失败，{e}")))?
            .check()
            .map_err(|e| UnholdError::System(format!("X11 窗口请求出错，{e}")))?;
    }
    conn.flush()
        .map_err(|e| UnholdError::System(format!("提交 X11 窗口请求失败，{e}")))?;
    if !matches!(request, WindowRequest::CloseExplorer) {
        return Ok(());
    }
    wait_for_windows_closed(&matched_windows, list_clients, Duration::from_secs(1))
}

fn wait_for_windows_closed(
    windows: &[u32],
    mut list_clients: impl FnMut() -> Result<Vec<u32>, UnholdError>,
    timeout: Duration,
) -> Result<(), UnholdError> {
    let deadline = Instant::now() + timeout;
    loop {
        let current = list_clients()?;
        if windows.iter().all(|w| !current.contains(w)) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(UnholdError::Busy {
                message: "文件管理器窗口仍未关闭，请手动确认后重试".into(),
                scan: None,
            });
        }
        thread::sleep(Duration::from_millis(60));
    }
}

fn send_signal(pid: u32, sig: i32) -> Result<(), UnholdError> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(()), // 进程已退出
        Some(libc::EPERM) => Err(UnholdError::PermissionDenied(format!(
            "无权向进程 PID {pid} 发送信号（需要更高权限）"
        ))),
        _ => Err(UnholdError::System(format!(
            "向进程 PID {pid} 发送信号 {sig} 失败: {err}"
        ))),
    }
}

fn wait_for_exit(
    pid: u32,
    expected_started_at: Option<u64>,
    timeout: Duration,
) -> Result<(), UnholdError> {
    let stat_path = format!("/proc/{pid}/stat");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match std::fs::read_to_string(&stat_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(UnholdError::System(format!(
                    "无法确认 PID {pid} 是否退出，{err}"
                )));
            }
            Ok(stat) => {
                if parse_proc_stat_is_dead_or_zombie(&stat) {
                    return Ok(());
                }
                if let Some(expected) = expected_started_at
                    && parse_proc_stat_start_time(&stat).is_some_and(|actual| actual != expected)
                {
                    return Ok(());
                }
            }
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(UnholdError::Busy {
        message: format!("进程 PID {pid} 在 {} ms 内未退出", timeout.as_millis()),
        scan: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_close_requires_a_complete_list_without_any_target() {
        let targets = [1, 2];
        assert!(wait_for_windows_closed(&targets, || Ok(vec![3]), Duration::ZERO).is_ok());
        assert!(matches!(
            wait_for_windows_closed(&targets, || Ok(vec![2, 3]), Duration::ZERO),
            Err(UnholdError::Busy { .. })
        ));
        assert!(matches!(
            wait_for_windows_closed(
                &targets,
                || Err(UnholdError::System("读取失败".into())),
                Duration::ZERO
            ),
            Err(UnholdError::System(_))
        ));
    }
}
