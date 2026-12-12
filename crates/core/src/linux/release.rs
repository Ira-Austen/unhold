use crate::model::{LockEntry, ReleaseAction, UnholdError};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

pub fn release_entry(entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
    if entry.is_system_critical || crate::risk::is_explorer_process(&entry.name) {
        return Err(UnholdError::PermissionDenied(format!(
            "请手动处理系统进程或文件管理器 {} (PID {})",
            entry.name, entry.pid
        )));
    }

    let started = std::fs::read_to_string(format!("/proc/{}/stat", entry.pid))
        .ok()
        .as_deref()
        .and_then(crate::linux_parsers::parse_proc_stat_start_time);
    if started.is_none() || started != entry.started_at {
        return Err(UnholdError::NotFound("进程身份已变化，请重新扫描".into()));
    }
    match action {
        ReleaseAction::CloseExplorerWindow => Err(UnholdError::Unsupported(
            "无法单独关闭文件管理器窗口，请手动关闭目标窗口".into(),
        )),
        ReleaseAction::GracefulClose => {
            send_signal(entry.pid, libc::SIGTERM)?;
            wait_for_exit(entry.pid, Duration::from_millis(1500))
        }
        ReleaseAction::CloseHandleOnly => Err(UnholdError::Unsupported(
            "Linux 平台不支持安全跨进程关闭单个 fd，请使用优雅退出 (graceful)".into(),
        )),
        ReleaseAction::ForceTerminate => {
            send_signal(entry.pid, libc::SIGKILL)?;
            wait_for_exit(entry.pid, Duration::from_millis(500))
        }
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

fn wait_for_exit(pid: u32, timeout: Duration) -> Result<(), UnholdError> {
    let proc_path = format!("/proc/{pid}");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !Path::new(&proc_path).exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(UnholdError::Busy {
        message: format!("进程 PID {pid} 在 {} ms 内未退出", timeout.as_millis()),
        scan: None,
    })
}
