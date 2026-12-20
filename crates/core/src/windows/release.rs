use crate::model::{LockEntry, ReleaseAction, UnholdError};
use crate::windows::OwnedHandle;
use std::ffi::c_void;
use std::path::PathBuf;
use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_CLOSE_SOURCE, DuplicateHandle, HANDLE, HWND, LPARAM, WAIT_OBJECT_0,
    WPARAM,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellWindows, IWebBrowserApp, ShellWindows};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW,
    SW_RESTORE, SetForegroundWindow, ShowWindowAsync, WM_CLOSE,
};
use windows::core::{BOOL, Interface};

pub fn release_entry(entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
    let pid = entry.pid;
    if entry.is_system_critical && action != ReleaseAction::CloseExplorerWindow {
        return Err(UnholdError::PermissionDenied(format!(
            "拒绝操作系统关键进程 {}",
            entry.name
        )));
    }
    let rights = match action {
        ReleaseAction::CloseExplorerWindow => return close_explorer_windows(&entry.locked_paths),
        ReleaseAction::GracefulClose if crate::office::app_name(entry).is_some() => {
            return request_office_window(entry, true);
        }
        ReleaseAction::GracefulClose => PROCESS_SYNCHRONIZE,
        ReleaseAction::CloseHandleOnly => PROCESS_DUP_HANDLE,
        ReleaseAction::ForceTerminate => PROCESS_TERMINATE,
    };
    let process = verified_process(entry, rights)?;
    match action {
        ReleaseAction::CloseExplorerWindow => unreachable!(),
        ReleaseAction::GracefulClose => graceful_close_pid(pid, &process),
        ReleaseAction::CloseHandleOnly => close_handles_only(pid, &process, &entry.raw_handles),
        ReleaseAction::ForceTerminate => unsafe { TerminateProcess(process.raw(), 1) }
            .map_err(|e| UnholdError::System(format!("TerminateProcess(PID {pid}) 失败: {e}"))),
    }
}

// 用同一个进程句柄验证创建时间并执行操作，避免 PID 被复用。
fn verified_process(
    entry: &LockEntry,
    rights: PROCESS_ACCESS_RIGHTS,
) -> Result<OwnedHandle, UnholdError> {
    let pid = entry.pid;
    let process = unsafe { OpenProcess(rights | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)
        .ok_or_else(|| UnholdError::PermissionDenied(format!("无法打开进程 PID {pid}")))?;
    if entry.started_at.is_none()
        || crate::windows::scanner::handle_start_time(&process) != entry.started_at
    {
        return Err(UnholdError::NotFound("进程身份已变化，请重新扫描".into()));
    }
    Ok(process)
}

/// 通过 COM IShellWindows 仅关闭停留在目标盘/目录的资源管理器窗口，绝不杀 explorer.exe
pub fn close_explorer_windows(target_paths: &[PathBuf]) -> Result<(), UnholdError> {
    if target_paths.is_empty() {
        return Err(UnholdError::System(
            "未提供目标路径，无法定位待关闭的资源管理器窗口".into(),
        ));
    }

    let prefixes: Vec<String> = target_paths
        .iter()
        .map(|p| {
            p.to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        })
        .collect();

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let did_init = hr.is_ok();
        struct ComGuard(bool);
        impl Drop for ComGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }
        let _guard = ComGuard(did_init);

        let shell_windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_ALL)
            .map_err(|e| UnholdError::System(format!("创建 IShellWindows COM 实例失败: {e}")))?;

        let count = shell_windows
            .Count()
            .map_err(|e| UnholdError::System(format!("获取资源管理器窗口数失败: {e}")))?;

        let mut closed = 0u32;
        // 倒序遍历，避免调用 Quit() 改变集合索引
        for i in (0..count).rev() {
            let idx = VARIANT::from(i);
            let Ok(disp) = shell_windows.Item(&idx) else {
                continue;
            };
            let Ok(browser) = disp.cast::<IWebBrowserApp>() else {
                continue;
            };
            let Ok(url_bstr) = browser.LocationURL() else {
                continue;
            };
            let url = url_bstr.to_string();
            if let Some(local_path) = decode_file_url(&url) {
                let lower = local_path.to_ascii_lowercase();
                let matches = prefixes.iter().any(|pref| {
                    lower == *pref
                        || (lower.starts_with(pref) && lower[pref.len()..].starts_with('\\'))
                });
                if matches && browser.Quit().is_ok() {
                    closed += 1;
                }
            }
        }

        if closed == 0 {
            return Err(UnholdError::Busy {
                message: "未能关闭目标路径下的资源管理器窗口，请手动关闭后重试".into(),
                scan: None,
            });
        }
    }

    Ok(())
}

/// 将 `file:///E:/%E6%96%87%E6%A1%A3` 解码为 `E:\文档`
pub(crate) fn decode_file_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("file:///")
        .or_else(|| url.strip_prefix("FILE:///"))?;
    let bytes = percent_decode(rest);
    let s = String::from_utf8_lossy(&bytes).replace('/', "\\");
    Some(s)
}

fn percent_decode(input: &str) -> Vec<u8> {
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn visible_windows(pid: u32) -> Result<Vec<HWND>, UnholdError> {
    struct EnumState {
        target_pid: u32,
        hwnds: Vec<HWND>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = unsafe { &mut *(lparam.0 as *mut EnumState) };
        let mut win_pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid == state.target_pid && IsWindowVisible(hwnd).as_bool() {
                state.hwnds.push(hwnd);
            }
        }
        BOOL(1)
    }

    let mut state = EnumState {
        target_pid: pid,
        hwnds: Vec::new(),
    };
    unsafe {
        EnumWindows(Some(enum_cb), LPARAM(&mut state as *mut EnumState as isize))
            .map_err(|e| UnholdError::System(format!("枚举窗口失败，{e}")))?;
    }
    Ok(state.hwnds)
}

pub(crate) fn focus_office_window(entry: &LockEntry) -> Result<(), UnholdError> {
    request_office_window(entry, false)
}

fn request_office_window(entry: &LockEntry, close: bool) -> Result<(), UnholdError> {
    let _process = verified_process(entry, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let windows: Vec<_> = visible_windows(entry.pid)?
        .into_iter()
        .map(|hwnd| {
            let mut title = [0u16; 1024];
            let len = unsafe { GetWindowTextW(hwnd, &mut title) } as usize;
            (hwnd, String::from_utf16_lossy(&title[..len]))
        })
        .collect();
    let hwnd = if close {
        crate::office::window_for_close(&windows, &entry.locked_paths)?
    } else {
        crate::office::select_window(&windows, &entry.locked_paths)
            .ok_or_else(|| UnholdError::NotFound("未能定位唯一的文档窗口".into()))?
    };
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != entry.pid {
            return Err(UnholdError::NotFound("窗口已变化".into()));
        }
        if close {
            return PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))
                .map_err(|e| UnholdError::System(format!("发送关窗请求失败，{e}")));
        }
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindowAsync(hwnd, SW_RESTORE);
        }
        if !SetForegroundWindow(hwnd).as_bool() {
            return Err(UnholdError::System("系统未允许切换窗口".into()));
        }
    }
    Ok(())
}

/// 向目标 PID 的顶层窗口发送 WM_CLOSE 并等待最多 1.5s 优雅退出
fn graceful_close_pid(pid: u32, process: &OwnedHandle) -> Result<(), UnholdError> {
    let hwnds = visible_windows(pid)?;
    if hwnds.is_empty() {
        return Err(UnholdError::Busy {
            message: format!("进程 PID {pid} 无可见顶层窗口，无法通过 WM_CLOSE 优雅关闭"),
            scan: None,
        });
    }

    for hwnd in hwnds {
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }

    let wait = unsafe { WaitForSingleObject(process.raw(), 1500) };
    if wait != WAIT_OBJECT_0 {
        return Err(UnholdError::Busy {
            message: format!("进程 PID {pid} 在 1.5 秒内未退出（可能正等待保存确认）"),
            scan: None,
        });
    }
    Ok(())
}

/// 进阶功能：仅断开目标进程中的指定句柄（DUPLICATE_CLOSE_SOURCE），不终止进程
fn close_handles_only(
    pid: u32,
    src_proc: &OwnedHandle,
    raw_handles: &[u64],
) -> Result<(), UnholdError> {
    if raw_handles.is_empty() {
        return Err(UnholdError::System("未提供待关闭的句柄值".into()));
    }

    let cur_proc = unsafe { GetCurrentProcess() };
    let mut closed = 0;
    for &raw in raw_handles {
        let mut dup = HANDLE::default();
        let ok = unsafe {
            DuplicateHandle(
                src_proc.raw(),
                HANDLE(raw as usize as *mut c_void),
                cur_proc,
                &mut dup,
                0,
                false,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if ok.is_ok() {
            closed += 1;
            if !dup.is_invalid() && !dup.0.is_null() {
                unsafe {
                    let _ = CloseHandle(dup);
                }
            }
        }
    }

    if closed == raw_handles.len() {
        Ok(())
    } else {
        Err(UnholdError::System(format!(
            "进程 PID {pid} 仅确认关闭 {closed}/{} 个指定句柄",
            raw_handles.len()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::decode_file_url;

    #[test]
    fn decodes_utf8_file_url() {
        let decoded = decode_file_url("file:///E:/%E6%B5%8B%E8%AF%95%20%E7%9B%AE%E5%BD%95/doc.txt");
        assert_eq!(decoded.as_deref(), Some(r"E:\测试 目录\doc.txt"));
    }
}
