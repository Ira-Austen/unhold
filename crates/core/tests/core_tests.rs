use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use unhold_core::model::{
    AccessMode, DeviceKind, EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction,
    RemovableDevice, RiskLevel, ScanResult, UnholdError,
};
use unhold_core::traits::{IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector};
use unhold_core::{safe_eject_device, SafeEjectOptions};

struct MockEngine {
    busy_until_released: AtomicBool,
    active_write_bps: u64,
    in_flight_io: u64,
    entries: Vec<LockEntry>,
    released_actions: Mutex<Vec<(u32, ReleaseAction)>>,
    eject_calls: AtomicUsize,
}

impl MockEngine {
    fn sample_device() -> RemovableDevice {
        RemovableDevice {
            id: "E:".into(),
            display_name: "TEST USB (E:)".into(),
            mount_points: vec![PathBuf::from(r"E:\")],
            block_device: Some(r"\\.\PhysicalDrive9".into()),
            kind: DeviceKind::UsbFlash,
            total_bytes: 16 * 1024 * 1024 * 1024,
            available_bytes: 8 * 1024 * 1024 * 1024,
            can_eject_media: false,
            can_power_off: true,
        }
    }
}

impl LockScanner for MockEngine {
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError> {
        Ok(ScanResult {
            target: target.display_label(),
            entries: self.entries.clone(),
            device_write_bps: self.active_write_bps,
            in_flight_io: self.in_flight_io,
            inaccessible_process_count: 0,
            scan_duration_ms: 12,
        })
    }
}

impl IoActivityProbe for MockEngine {
    fn probe_device_write(
        &self,
        _device: &RemovableDevice,
        duration_ms: u64,
    ) -> Result<IoProbeSample, UnholdError> {
        Ok(IoProbeSample {
            write_bytes_per_sec: self.active_write_bps,
            in_flight_io: self.in_flight_io,
            sample_duration_ms: duration_ms,
            pending_dirty_bytes: 0,
        })
    }
}

impl ProcessReleaser for MockEngine {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
        self.released_actions
            .lock()
            .unwrap()
            .push((entry.pid, action));
        self.busy_until_released.store(false, Ordering::SeqCst);
        Ok(())
    }
}

impl VolumeEjector for MockEngine {
    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
        self.eject_calls.fetch_add(1, Ordering::SeqCst);
        if self.busy_until_released.load(Ordering::SeqCst) {
            return Err(UnholdError::Busy {
                message: "device busy".into(),
                scan: None,
            });
        }
        Ok(EjectOutcome {
            device_id: device.id.clone(),
            flushed: true,
            unmounted: true,
            media_ejected: false,
            powered_off: true,
            message: "ejected".into(),
        })
    }
}

#[test]
fn safe_eject_blocks_active_write_even_with_force() {
    let dev = MockEngine::sample_device();
    let engine = MockEngine {
        busy_until_released: AtomicBool::new(true),
        active_write_bps: 12_500_000,
        in_flight_io: 4,
        entries: vec![LockEntry {
            pid: 4242,
            ppid: Some(100),
            name: "copy_tool.exe".into(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: false,
            access_mode: AccessMode::Write,
            risk: RiskLevel::ActiveWrite,
            write_bytes_per_sec: 12_500_000,
            locked_paths: vec![PathBuf::from(r"E:\big.iso")],
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        eject_calls: AtomicUsize::new(0),
    };

    let err = safe_eject_device(
        &engine,
        &dev,
        SafeEjectOptions {
            release_safe: true,
            force: true,
            probe_ms: 50,
        },
    )
    .expect_err("活跃写入必须触发拦截");

    assert_eq!(err.exit_code(), 3);
    assert!(
        engine.released_actions.lock().unwrap().is_empty(),
        "活跃写入时绝不能执行任何进程释放动作"
    );
}

#[test]
fn safe_eject_closes_explorer_window_without_killing_explorer() {
    let dev = MockEngine::sample_device();
    let engine = MockEngine {
        busy_until_released: AtomicBool::new(true),
        active_write_bps: 0,
        in_flight_io: 0,
        entries: vec![LockEntry {
            pid: 999,
            ppid: Some(1),
            name: "explorer.exe".into(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: true,
            access_mode: AccessMode::WorkingDir,
            risk: RiskLevel::Caution,
            write_bytes_per_sec: 0,
            locked_paths: vec![PathBuf::from(r"E:\")],
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        eject_calls: AtomicUsize::new(0),
    };

    let outcome = safe_eject_device(
        &engine,
        &dev,
        SafeEjectOptions {
            release_safe: true,
            force: false,
            probe_ms: 50,
        },
    )
    .expect("应优雅关闭资源管理器窗口后弹出成功");

    assert!(outcome.powered_off);
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![(999, ReleaseAction::CloseExplorerWindow)]
    );
}

#[test]
fn safe_eject_auto_releases_safe_and_idle_caution_without_force_kill() {
    let dev = MockEngine::sample_device();
    let engine = MockEngine {
        busy_until_released: AtomicBool::new(true),
        active_write_bps: 0,
        in_flight_io: 0,
        entries: vec![
            LockEntry {
                pid: 1001,
                ppid: Some(1),
                name: "reader.exe".into(),
                exe_path: None,
                user: None,
                is_current_user: true,
                is_system_critical: false,
                access_mode: AccessMode::ReadOnly,
                risk: RiskLevel::Safe,
                write_bytes_per_sec: 0,
                locked_paths: vec![PathBuf::from(r"E:\doc.pdf")],
                raw_handles: vec![0x10],
            },
            LockEntry {
                pid: 1002,
                ppid: Some(1),
                name: "editor.exe".into(),
                exe_path: None,
                user: None,
                is_current_user: true,
                is_system_critical: false,
                access_mode: AccessMode::Write,
                risk: RiskLevel::Caution,
                write_bytes_per_sec: 0,
                locked_paths: vec![PathBuf::from(r"E:\notes.txt")],
                raw_handles: vec![],
            },
        ],
        released_actions: Mutex::new(Vec::new()),
        eject_calls: AtomicUsize::new(0),
    };

    let outcome = safe_eject_device(
        &engine,
        &dev,
        SafeEjectOptions {
            release_safe: true,
            force: false,
            probe_ms: 50,
        },
    )
    .expect("一键安全弹出应自动温和释放常规与静止读写占用");

    assert!(outcome.powered_off);
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![
            (1001, ReleaseAction::GracefulClose),
            (1002, ReleaseAction::GracefulClose),
        ]
    );
}

#[test]
fn safe_eject_does_not_false_block_on_zero_bps_read_inflight() {
    let dev = MockEngine::sample_device();
    // 模拟设备 0 B/s 写入但存在瞬时读在途 I/O = 1，且占用进程仅为只读/文件管理器（无写入句柄）
    let engine = MockEngine {
        busy_until_released: AtomicBool::new(true),
        active_write_bps: 0,
        in_flight_io: 1,
        entries: vec![LockEntry {
            pid: 2048,
            ppid: Some(1),
            name: "dde-file-manager".into(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: false,
            access_mode: AccessMode::WorkingDir,
            risk: RiskLevel::Safe,
            write_bytes_per_sec: 4096, // 模拟进程写系统盘缓存的噪音
            locked_paths: vec![PathBuf::from("/media/user/USB")],
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        eject_calls: AtomicUsize::new(0),
    };

    let outcome = safe_eject_device(
        &engine,
        &dev,
        SafeEjectOptions {
            release_safe: true,
            force: false,
            probe_ms: 50,
        },
    )
    .expect("0 B/s 且无写入句柄时不应触发高危写入误拦截");

    assert!(outcome.powered_off);
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![(2048, ReleaseAction::CloseExplorerWindow)]
    );
}

#[cfg(windows)]
#[test]
fn windows_single_file_lock_detection_and_pipe_deadlock_resilience() {
    use std::process::Command;
    use std::time::{Duration, Instant};
    use unhold_core::windows::WindowsEngine;

    let temp_dir = std::env::temp_dir().join(format!("unhold-it-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);
    let temp_file = temp_dir.join("locked.txt");
    let ready_file = temp_dir.join("ready.flag");
    std::fs::write(&temp_file, b"hello unhold").expect("write temp file");
    let _ = std::fs::remove_file(&ready_file);

    // 启动子进程打开文件并写入 ready 标记，避免 CI 冷启动 PowerShell 竞态
    let ps_cmd = format!(
        "$fs = [System.IO.File]::Open('{}', 'Open', 'ReadWrite', 'None'); [System.IO.File]::WriteAllText('{}', '1'); Start-Sleep -Seconds 15; $fs.Close()",
        temp_file.display().to_string().replace('\'', "''"),
        ready_file.display().to_string().replace('\'', "''"),
    );
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_cmd])
        .spawn()
        .expect("spawn powershell locker");

    for _ in 0..120 {
        if ready_file.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let engine = WindowsEngine::new();
    let scan_res = engine.scan(&LockTarget::File(temp_file.clone()));

    let started = Instant::now();
    let dir_res = engine.scan(&LockTarget::Directory(temp_dir.clone()));
    let elapsed = started.elapsed();

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&ready_file);
    let _ = std::fs::remove_file(&temp_file);
    let _ = std::fs::remove_dir_all(&temp_dir);

    match scan_res {
        Ok(res) => {
            assert!(
                res.entries.iter().any(|e| e.pid == child.id()),
                "应通过 Restart Manager 检测到锁定文件的子进程 PID (实际: {:?})",
                res.entries
            );
        }
        Err(UnholdError::PermissionDenied(_)) => {
            // 在受限 AppContainer / 低完整性沙箱中系统可能拒绝句柄表查询，返回退出码 4 符合设计规范
        }
        Err(other) => panic!("意外扫描错误: {other}"),
    }

    match dir_res {
        Ok(_) | Err(UnholdError::PermissionDenied(_)) => {}
        Err(other) => panic!("目录扫描返回意外错误: {other}"),
    }

    assert!(
        elapsed < Duration::from_secs(5),
        "目录句柄扫描不应死锁，实际耗时: {:?}",
        elapsed
    );
}

/// 开发文档 10.1 #1 死锁压测（Windows）：
/// 后台刻意启动一个处于阻塞读写/等待连接状态的命名管道服务，验证整目录扫描绝不挂起且在规定时间内返回。
#[cfg(windows)]
#[test]
fn windows_blocking_named_pipe_does_not_deadlock_scanner() {
    use std::process::Command;
    use std::time::{Duration, Instant};
    use unhold_core::windows::WindowsEngine;

    let pipe_name = format!("unhold-deadlock-test-{}", std::process::id());
    let temp_dir = std::env::temp_dir().join(format!("unhold-pipe-dir-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);

    let ps_pipe_server = format!(
        "$p = New-Object System.IO.Pipes.NamedPipeServerStream('{}', [System.IO.Pipes.PipeDirection]::InOut, 1); $p.WaitForConnection()",
        pipe_name
    );
    let mut pipe_child = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_pipe_server])
        .spawn()
        .expect("spawn blocking named pipe server");

    // 等待子进程创建并阻塞在 WaitForConnection 上
    std::thread::sleep(Duration::from_millis(600));

    let engine = WindowsEngine::new();
    let started = Instant::now();
    let res = engine.scan(&LockTarget::Directory(temp_dir.clone()));
    let elapsed = started.elapsed();

    let _ = pipe_child.kill();
    let _ = pipe_child.wait();
    let _ = std::fs::remove_dir_all(&temp_dir);

    match res {
        Ok(_) | Err(UnholdError::PermissionDenied(_)) => {}
        Err(other) => panic!("命名管道死锁压测返回意外错误: {other}"),
    }

    assert!(
        elapsed < Duration::from_secs(3),
        "存在阻塞命名管道时扫描耗时异常（疑似死锁）: {:?}",
        elapsed
    );
}
