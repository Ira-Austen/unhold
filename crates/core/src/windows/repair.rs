use crate::model::{DeviceKind, RemovableDevice, RepairOutcome, UnholdError};
use crate::windows::{extract_drive_id, from_wide_null, to_wide_null};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows 外置存储原生 `chkdsk` 扫描与修复（权威支持 NTFS / exFAT / FAT32）：
/// - `fast = true` 且卷为 NTFS 时自动附加 `/i /c`（跳过耗时索引严格检查与目录循环校验，提速 3~5 倍且完整清脏位）
/// - FAT32 / exFAT 仅使用 `/f /x`（微软规定 `/i /c` 为 NTFS 专属参数，不误加防报错）
/// - 已具备管理员权限：后台静默执行 `chcp 65001 && chkdsk.exe ...` 并捕获完整 UTF-8 报告
/// - 普通权限：通过 UAC 拉起可见的管理员命令行窗口实时展示修复进度
pub fn repair_device(device: &RemovableDevice, fast: bool) -> Result<RepairOutcome, UnholdError> {
    if device.kind == DeviceKind::OpticalDrive {
        return Err(UnholdError::Unsupported(
            "光驱只读介质不支持磁盘扫描修复".into(),
        ));
    }

    let drive_id = extract_drive_id(&device.id)
        .or_else(|| {
            device
                .mount_points
                .first()
                .and_then(|p| extract_drive_id(&p.to_string_lossy()))
        })
        .ok_or_else(|| UnholdError::NotFound(format!("无法解析目标卷盘符: {}", device.id)))?;

    let fs_name = query_filesystem_name(&drive_id);
    let is_ntfs = fs_name.eq_ignore_ascii_case("NTFS");
    let chkdsk_args = if fast && is_ntfs {
        format!("{drive_id} /f /x /i /c")
    } else {
        format!("{drive_id} /f /x")
    };
    let mode_label = if fast && is_ntfs {
        "快速修复 (NTFS /f /x /i /c)"
    } else if fast {
        "快速修复 (/f /x)"
    } else {
        "完整修复 (/f /x)"
    };

    let external = !is_current_process_elevated();
    let (code, details) = if !external {
        // 使用 chcp 65001 确保中文 Windows 下的 chkdsk 输出为标准 UTF-8
        let cmdline = format!("chcp 65001 >nul && chkdsk.exe {chkdsk_args}");
        let output = Command::new("cmd.exe")
            .args(["/C", &cmdline])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| UnholdError::System(format!("启动 chkdsk 失败: {e}")))?;

        let code = output.status.code().unwrap_or(-1);
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        let err_txt = String::from_utf8_lossy(&output.stderr);
        if !err_txt.trim().is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&err_txt);
        }

        let details = compact_lines(&combined, 10);
        (code, details)
    } else {
        let verb = to_wide_null("runas");
        let file = to_wide_null("chkdsk.exe");
        let params = to_wide_null(chkdsk_args);
        let mut request = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe { ShellExecuteExW(&mut request) }
            .map_err(|e| UnholdError::PermissionDenied(format!("管理员修复未启动，{e}")))?;
        let process = crate::windows::OwnedHandle::new(request.hProcess)
            .ok_or_else(|| UnholdError::System("无法获取修复任务状态".into()))?;
        let mut status = 0;
        if unsafe { WaitForSingleObject(process.raw(), INFINITE) } != WAIT_OBJECT_0
            || unsafe { GetExitCodeProcess(process.raw(), &mut status) }.is_err()
        {
            return Err(UnholdError::System("无法确认修复任务已完成".into()));
        }
        (
            status as i32,
            format!("管理员窗口中的 chkdsk 已结束，状态码 {status}"),
        )
    };
    let result = match code {
        0 => "未发现错误",
        1 => "已修复错误",
        2 => {
            return Err(UnholdError::System(format!(
                "chkdsk 状态码为 2，请核对清理结果。\n{details}"
            )));
        }
        _ => {
            return Err(UnholdError::System(format!(
                "chkdsk 返回状态码 {code}，未确认修复成功。\n{details}"
            )));
        }
    };
    Ok(RepairOutcome {
        device_id: device.id.clone(),
        repaired: code == 1,
        launched_external: external,
        summary: format!("{drive_id} {mode_label}已结束，{result}"),
        details,
    })
}

fn query_filesystem_name(drive_id: &str) -> String {
    let root = to_wide_null(format!("{drive_id}\\"));
    let mut fs_buf = [0u16; 32];
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_buf),
        )
    };
    if ok.is_ok() {
        from_wide_null(&fs_buf)
    } else {
        String::new()
    }
}

fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn compact_lines(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
