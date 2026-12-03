use std::path::PathBuf;
use unhold_core::model::UnholdError;

/// 按需提权执行 `unhold-cli` 并取回其 JSON 输出
/// - Windows: 通过 `ShellExecuteExW(runas)` 提权，经由临时文件回传 JSON（规避 UAC 无法继承 stdout 管道的问题）
/// - Linux: 优先检测系统 `pkexec`，不存在时优雅降级提示
pub fn run_elevated_cli(args: &[String]) -> Result<String, UnholdError> {
    let exe = std::env::current_exe()
        .map_err(|e| UnholdError::System(format!("无法定位当前可执行文件: {e}")))?;
    run_elevated_binary(&exe, args)
}

pub fn run_elevated_binary(exe: &PathBuf, args: &[String]) -> Result<String, UnholdError> {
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
fn run_elevated_windows(exe: &PathBuf, args: &[String]) -> Result<String, UnholdError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn quote_arg(a: &str) -> String {
        if a.is_empty() || a.contains([' ', '\t', '"']) {
            format!("\"{}\"", a.replace('"', "\\\""))
        } else {
            a.to_string()
        }
    }

    let out_file = std::env::temp_dir().join(format!(
        "unhold-elevated-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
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
    if !h_proc.is_invalid() && !h_proc.0.is_null() {
        unsafe {
            let _ = WaitForSingleObject(h_proc, INFINITE);
            let _ = GetExitCodeProcess(h_proc, &mut exit_code);
            let _ = CloseHandle(h_proc);
        }
    }

    let content = std::fs::read_to_string(&out_file).unwrap_or_default();
    let _ = std::fs::remove_file(&out_file);

    if content.is_empty() && exit_code != 0 {
        return Err(UnholdError::System(format!(
            "提权助手执行失败 (退出码 {exit_code})"
        )));
    }
    Ok(content)
}

#[cfg(target_os = "linux")]
fn run_elevated_linux(exe: &PathBuf, args: &[String]) -> Result<String, UnholdError> {
    use std::path::Path;
    use std::process::Command;

    let pkexec_path = ["/usr/bin/pkexec", "/bin/pkexec"]
        .into_iter()
        .find(|p| Path::new(p).exists());

    let Some(pkexec) = pkexec_path else {
        return Err(UnholdError::PermissionDenied(
            "系统未检测到 pkexec，无法发起管理员深度扫描；当前用户下的全部功能仍可免 root 正常使用".into(),
        ));
    };

    let output = Command::new(pkexec)
        .arg(exe)
        .args(args)
        .arg("--json")
        .output()
        .map_err(|e| UnholdError::System(format!("启动 pkexec 失败: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if stdout.trim().is_empty() && !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UnholdError::PermissionDenied(format!(
            "管理员授权失败或已取消: {}",
            stderr.trim()
        )));
    }
    Ok(stdout)
}
