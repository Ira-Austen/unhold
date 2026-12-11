use crate::model::{DeviceKind, RemovableDevice, RepairOutcome, UnholdError};
use crate::windows::{extract_drive_id, from_wide_null, to_wide_null};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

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

    if is_current_process_elevated() {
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
        // chkdsk 返回码：0 = 无错误，2 = 已执行清理/修复，3 = 无法检查或仍存在未修复错误
        if code == 0 || code == 2 {
            let summary = if code == 0 {
                format!("已完成 {drive_id} {mode_label}，文件系统正常")
            } else {
                format!("已完成 {drive_id} {mode_label}，错误已修复")
            };
            Ok(RepairOutcome {
                device_id: device.id.clone(),
                repaired: true,
                launched_external: false,
                summary,
                details,
            })
        } else {
            Err(UnholdError::System(if details.is_empty() {
                format!("chkdsk 返回错误码 {code}，请确认设备未被高权限进程锁定后重试")
            } else {
                format!("chkdsk 返回状态码 {code}：\n{details}")
            }))
        }
    } else {
        // 普通用户下弹出一次 UAC，打开可见控制台窗口执行 chkdsk 并等待用户查看结果
        let verb = to_wide_null("runas");
        let file = to_wide_null("cmd.exe");
        let params = to_wide_null(format!(
            "/K title unhold 磁盘修复 ({drive_id}) && chkdsk.exe {chkdsk_args}"
        ));
        let ret = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR(params.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (ret.0 as isize) > 32 {
            Ok(RepairOutcome {
                device_id: device.id.clone(),
                repaired: true,
                launched_external: true,
                summary: format!("已在管理员窗口启动 {drive_id} {mode_label}"),
                details: "请在弹出的管理员命令行窗口中查看实时修复进度与最终结果。".into(),
            })
        } else {
            Err(UnholdError::PermissionDenied(
                "已取消管理员授权，未启动磁盘扫描修复".into(),
            ))
        }
    }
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
