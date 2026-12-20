use std::path::Path;
use unhold_core::model::UnholdError;

/// 按需提权执行 `unhold-cli` 并取回其 JSON 输出
/// - Windows: 通过 `ShellExecuteExW(runas)` 提权，经由临时文件回传 JSON（规避 UAC 无法继承 stdout 管道的问题）
/// - Linux: 优先检测系统 `pkexec`，不存在时优雅降级提示
pub fn run_elevated_cli(args: &[String]) -> Result<String, UnholdError> {
    let exe = std::env::current_exe()
        .map_err(|e| UnholdError::System(format!("无法定位当前可执行文件: {e}")))?;
    run_elevated_binary(&exe, args)
}

pub fn run_elevated_binary(exe: &Path, args: &[String]) -> Result<String, UnholdError> {
    #[cfg(windows)]
    {
        run_elevated_windows(exe, args)
    }

    #[cfg(target_os = "linux")]
    {
        run_elevated_linux(exe, args)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (exe, args);
        Err(UnholdError::Unsupported("当前平台不支持自动提权".into()))
    }
}

#[cfg(windows)]
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }

    // 双引号前的反斜杠必须成对转义，包括路径末尾紧邻结束引号的部分。
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        let count = if ch == '"' { slashes * 2 + 1 } else { slashes };
        result.extend(std::iter::repeat_n('\\', count));
        result.push(ch);
        slashes = 0;
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}

#[cfg(windows)]
fn run_elevated_windows(exe: &Path, args: &[String]) -> Result<String, UnholdError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::core::PCWSTR;

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    let out_file = std::env::temp_dir().join(format!(
        "unhold-elevated-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));

    let mut full_args: Vec<String> = args.to_vec();
    full_args.push("--json".into());
    full_args.push("--output-file".into());
    full_args.push(out_file.display().to_string());

    let params_str = full_args
        .iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ");

    let verb = wide("runas");
    let file = wide(exe);
    let params = wide(&params_str);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    if unsafe { ShellExecuteExW(&mut sei) }.is_err() {
        return Err(UnholdError::PermissionDenied(
            "UAC 提权请求被用户取消或系统拒绝".into(),
        ));
    }

    let mut exit_code = 1u32;
    // 复制到本地变量，避免 32 位 (i686) 下 packed SHELLEXECUTEINFOW 字段未对齐引用 (E0793)
    let h_proc = sei.hProcess;
    if h_proc.is_invalid() {
        return Err(UnholdError::System("无法取得提权助手进程".into()));
    }
    let finished = unsafe {
        let ok = WaitForSingleObject(h_proc, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(h_proc, &mut exit_code).is_ok();
        let _ = CloseHandle(h_proc);
        ok
    };
    if !finished {
        return Err(UnholdError::System("无法确认提权助手已完成".into()));
    }
    let result = std::fs::read_to_string(&out_file);
    let _ = std::fs::remove_file(&out_file);
    match result {
        Ok(content) => check_output(exit_code as i32, content, ""),
        Err(e) => check_output(
            exit_code as i32,
            String::new(),
            &format!("读取助手输出失败，{e}"),
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_elevated_linux(exe: &Path, args: &[String]) -> Result<String, UnholdError> {
    use std::process::Command;

    let pkexec_path = ["/usr/bin/pkexec", "/bin/pkexec"]
        .into_iter()
        .find(|p| Path::new(p).exists());

    let Some(pkexec) = pkexec_path else {
        return Err(UnholdError::PermissionDenied(
            "系统未检测到 pkexec，无法发起管理员深度扫描。仍可扫描当前用户能访问的进程。".into(),
        ));
    };

    let output = Command::new(pkexec)
        .stdin(std::process::Stdio::null())
        .arg(exe)
        .args(args)
        .arg("--json")
        .output()
        .map_err(|e| UnholdError::System(format!("启动 pkexec 失败: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    check_output(
        output.status.code().unwrap_or(1),
        stdout,
        &String::from_utf8_lossy(&output.stderr),
    )
}

fn check_output(code: i32, raw: String, stderr: &str) -> Result<String, UnholdError> {
    let json = serde_json::from_str::<serde_json::Value>(&raw);
    // 有效 JSON 中的文件名和进程名不参与系统授权错误匹配。
    if json.is_err() || (code != 0 && json.as_ref().is_ok_and(|v| v["error"].is_null())) {
        let text = if json.is_err() {
            format!("{raw}\n{stderr}")
        } else {
            stderr.to_owned()
        };
        if let Some(failure) = unhold_core::linux_parsers::authorization_failure(Some(code), &text)
        {
            return Err(UnholdError::PermissionDenied(failure.message().into()));
        }
    }
    if code != 0 || json.as_ref().is_ok_and(|v| v["ok"] == false) {
        let value = json.unwrap_or_default();
        let fallback_text = if !stderr.trim().is_empty() {
            stderr.trim()
        } else if value.is_null() {
            raw.trim()
        } else {
            ""
        };
        let message = value["error"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_text);
        let status = if code != 0 {
            code
        } else {
            value["exit_code"].as_i64().unwrap_or(1) as i32
        };
        return Err(UnholdError::Helper {
            code: if (1..=255).contains(&status) {
                status
            } else {
                1
            },
            message: if message.is_empty() {
                format!("提权助手执行失败（状态码 {code}）")
            } else {
                message.into()
            },
        });
    }
    json.map_err(|e| UnholdError::System(format!("提权助手未返回有效 JSON，{stderr} {e}")))?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn quotes_directory_paths_without_absorbing_following_options() {
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg(r"E:\"), r"E:\");
        assert_eq!(quote_arg(r"E:\My USB\资料\"), r#""E:\My USB\资料\\""#);
        assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn helper_requires_valid_output_and_success() {
        for payload in ["", "broken"] {
            assert!(check_output(0, payload.into(), "").is_err());
        }
        for code in [0, 4] {
            let e = check_output(
                code,
                r#"{"ok":false,"exit_code":4,"error":"denied"}"#.into(),
                "",
            )
            .unwrap_err();
            assert_eq!(e.exit_code(), 4);
            assert_eq!(e.to_string(), "denied");
        }
        assert_eq!(
            check_output(5, "{}".into(), "missing")
                .unwrap_err()
                .exit_code(),
            5
        );
        assert_eq!(check_output(0, "{}".into(), "").unwrap(), "{}");
    }

    #[test]
    fn uos_developer_mode_error_on_stdout_or_stderr_maps_to_permission_denied() {
        let uos_msg =
            "No root privileges. Please request root access in developer mode in Control Center.";
        for code in [0, 1] {
            for (raw, err_out) in [(uos_msg, ""), ("", uos_msg)] {
                let err = check_output(code, raw.into(), err_out).unwrap_err();
                assert!(matches!(err, UnholdError::PermissionDenied(_)));
                assert!(err.to_string().contains("开发者模式"));
            }
        }
        let valid = r#"{"target":"/path/developer mode","entries":[]}"#;
        assert_eq!(check_output(0, valid.into(), "").unwrap(), valid);
        let cancelled = check_output(
            126,
            String::new(),
            "Error executing command: Request dismissed",
        )
        .unwrap_err();
        assert!(matches!(cancelled, UnholdError::PermissionDenied(_)));
        assert!(cancelled.to_string().contains("已取消"));
    }
}
