use crate::model::{LockEntry, ReleaseAction, UnholdError};
use crate::windows::{extract_drive_id, OwnedHandle};
use std::ffi::c_void;
use std::path::PathBuf;
use windows::core::{Interface, BOOL};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_CLOSE_SOURCE, HANDLE, HWND, LPARAM, WAIT_OBJECT_0,
    WPARAM,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_DUP_HANDLE,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellWindows, IWebBrowserApp, ShellWindows};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
};

pub fn release_entry(entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
    match action {
        ReleaseAction::CloseExplorerWindow => close_explorer_windows(&entry.locked_paths),
        ReleaseAction::GracefulClose => graceful_close_pid(entry.pid),
        ReleaseAction::CloseHandleOnly => close_handles_only(entry.pid, &entry.raw_handles),
        ReleaseAction::ForceTerminate => {
            if entry.is_system_critical {
                return Err(UnholdError::PermissionDenied(format!(
                    "拒绝强杀系统关键进程 {} (PID {})，请改用温和关闭窗口方式",
                    entry.name, entry.pid
                )));
            }
            force_terminate_pid(entry.pid)
        }
    }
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
            let s = p.to_string_lossy();
            if let Some(drive) = extract_drive_id(&s) {
                drive.to_ascii_lowercase()
            } else {
                s.trim_end_matches('\\').to_ascii_lowercase()
            }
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

        let shell_windows: IShellWindows =
            CoCreateInstance(&ShellWindows, None, CLSCTX_ALL).map_err(|e| {
                UnholdError::System(format!("创建 IShellWindows COM 实例失败: {e}"))
            })?;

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
                        || (lower.starts_with(pref)
                            && lower[pref.len()..].starts_with('\\'))
                });
                if matches && browser.Quit().is_ok() {
                    closed += 1;
                }
            }
        }

        if closed == 0 {
            tracing::debug!("未匹配到需要关闭的资源管理器窗口");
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
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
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

/// 向目标 PID 的顶层窗口发送 WM_CLOSE 并等待最多 1.5s 优雅退出
fn graceful_close_pid(pid: u32) -> Result<(), UnholdError> {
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
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut state as *mut EnumState as isize));
    }

    if state.hwnds.is_empty() {
        return Err(UnholdError::Busy {
            message: format!("进程 PID {pid} 无可见顶层窗口，无法通过 WM_CLOSE 优雅关闭"),
            scan: None,
        });
    }

    for hwnd in state.hwnds {
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }

    if let Some(proc) = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)
    {
        let wait = unsafe { WaitForSingleObject(proc.raw(), 1500) };
        if wait != WAIT_OBJECT_0 {
            return Err(UnholdError::Busy {
                message: format!("进程 PID {pid} 在 1.5 秒内未退出（可能正等待保存确认）"),
                scan: None,
            });
        }
    }

    Ok(())
}

/// 进阶功能：仅断开目标进程中的指定句柄（DUPLICATE_CLOSE_SOURCE），不终止进程
fn close_handles_only(pid: u32, raw_handles: &[u64]) -> Result<(), UnholdError> {
    if raw_handles.is_empty() {
        return Err(UnholdError::System("未提供待关闭的句柄值".into()));
    }

    let src_proc = unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)
        .ok_or_else(|| {
            UnholdError::PermissionDenied(format!("无权操作进程 PID {pid} 的句柄"))
        })?;

    let cur_proc = unsafe { GetCurrentProcess() };
    let mut closed_any = false;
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
            closed_any = true;
            if !dup.is_invalid() && !dup.0.is_null() {
                unsafe {
                    let _ = CloseHandle(dup);
                }
            }
        }
    }

    if closed_any {
        Ok(())
    } else {
        Err(UnholdError::System(format!(
            "未能关闭进程 PID {pid} 的指定句柄"
        )))
    }
}

fn force_terminate_pid(pid: u32) -> Result<(), UnholdError> {
    let proc = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)
        .ok_or_else(|| UnholdError::PermissionDenied(format!("无权终止进程 PID {pid}")))?;

    unsafe { TerminateProcess(proc.raw(), 1) }
        .map_err(|e| UnholdError::System(format!("TerminateProcess(PID {pid}) 失败: {e}")))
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
