use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use unhold_core::model::{
    AccessMode, DeviceKind, EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction,
    RemovableDevice, RiskLevel, ScanResult, UnholdError,
};
use unhold_core::traits::{IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector};
use unhold_core::{SafeEjectOptions, safe_eject_device};

#[derive(Default)]
struct MockEngine {
    sibling_write_bps: Option<u64>,
    fail_release: bool,
    fail_probe: Option<usize>,
    fail_scan: Option<usize>,
    incomplete_scan: bool,
    swap_after_scan: bool,
    incomplete_eject: bool,
    probes: AtomicUsize,
    scans: AtomicUsize,
    later_entries: Option<Vec<LockEntry>>,
    later_queue: Option<u64>,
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
            identity: Some("test-volume".into()),
            display_name: "TEST USB (E:)".into(),
            mount_points: vec![PathBuf::from(r"E:\")],
            block_device: Some(r"\\.\PhysicalDrive9".into()),
            file_system: Some("exFAT".into()),
            model: Some("TEST USB".into()),
            kind: DeviceKind::UsbFlash,
            total_bytes: 16 * 1024 * 1024 * 1024,
            available_bytes: 8 * 1024 * 1024 * 1024,
            is_read_only: false,
            can_eject_media: false,
            can_power_off: true,
        }
    }
}

impl unhold_core::traits::DeviceProvider for MockEngine {
    fn list_removable_devices(&self) -> Result<Vec<RemovableDevice>, UnholdError> {
        let mut device = Self::sample_device();
        if self.swap_after_scan && self.scans.load(Ordering::SeqCst) > 0 {
            device.identity = Some("replacement".into());
        }
        if self.sibling_write_bps.is_some() {
            let mut sibling = device.clone();
            sibling.id = "F:".into();
            sibling.display_name = "TEST USB (F:)".into();
            sibling.mount_points = vec![PathBuf::from(r"F:\")];
            return Ok(vec![device, sibling]);
        }
        Ok(vec![device])
    }
}

impl LockScanner for MockEngine {
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError> {
        let index = self.scans.fetch_add(1, Ordering::SeqCst);
        if self.fail_scan == Some(index) {
            return Err(UnholdError::System("模拟扫描失败".into()));
        }
        Ok(ScanResult {
            target: target.display_label(),
            entries: if index > 0 {
                self.later_entries.as_ref().unwrap_or(&self.entries).clone()
            } else {
                self.entries.clone()
            },
            probe_error: self
                .incomplete_scan
                .then(|| "扫描不完整，句柄查询超时".into()),
            device_write_bps: 0,
            in_flight_io: 0,
            inaccessible_process_count: 0,
            scan_duration_ms: 12,
        })
    }
}

impl IoActivityProbe for MockEngine {
    fn probe_device_write(
        &self,
        device: &RemovableDevice,
        duration_ms: u64,
    ) -> Result<IoProbeSample, UnholdError> {
        let i = self.probes.fetch_add(1, Ordering::SeqCst);
        if self.fail_probe == Some(i) {
            return Err(UnholdError::System("模拟采样失败".into()));
        }
        Ok(IoProbeSample {
            write_bytes_per_sec: if device.id == "F:" {
                self.sibling_write_bps.unwrap_or_default()
            } else {
                self.active_write_bps
            },
            in_flight_io: if i == 0 {
                self.in_flight_io
            } else {
                self.later_queue.unwrap_or(self.in_flight_io)
            },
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
        if self.fail_release {
            return Err(UnholdError::System("模拟释放失败".into()));
        }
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
            powered_off: !self.incomplete_eject,
            message: "ejected".into(),
        })
    }
}

#[test]
fn multi_scan_rejects_partial_or_empty_targets() {
    let engine = unhold_core::PlatformEngine::new();
    let present = std::env::current_exe().unwrap();
    let missing = present.with_file_name(format!("unhold-missing-{}.txt", std::process::id()));
    for paths in [vec![], vec![present, missing]] {
        let target = LockTarget::from_paths(paths);
        assert!(matches!(
            engine.scan(&target),
            Err(UnholdError::NotFound(_))
        ));
    }
}

#[test]
fn sibling_write_or_incomplete_probe_stops_whole_disk_before_eject() {
    for (bps, fail_probe) in [(4096, None), (0, Some(1))] {
        let engine = MockEngine {
            sibling_write_bps: Some(bps),
            fail_probe,
            ..Default::default()
        };
        let err = auto_eject(&engine).unwrap_err();
        assert_eq!(err.exit_code(), if bps > 0 { 3 } else { 2 });
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 0);
        assert!(engine.released_actions.lock().unwrap().is_empty());
    }
    let idle = MockEngine {
        sibling_write_bps: Some(0),
        ..Default::default()
    };
    auto_eject(&idle).unwrap();
    assert_eq!(idle.eject_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn multiple_volumes_recheck_the_primary_and_stop_on_media_change() {
    for (active_write_bps, swap_after_scan, exit_code) in [(128, false, 3), (0, true, 5)] {
        let engine = MockEngine {
            sibling_write_bps: Some(0),
            active_write_bps,
            swap_after_scan,
            ..Default::default()
        };
        assert_eq!(auto_eject(&engine).unwrap_err().exit_code(), exit_code);
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 0);
        assert!(engine.released_actions.lock().unwrap().is_empty());
    }
}

#[test]
fn busy_without_visible_holders_preserves_the_system_reason() {
    for release_safe in [false, true] {
        let engine = MockEngine {
            busy_until_released: AtomicBool::new(true),
            ..Default::default()
        };
        let err = safe_eject_device(
            &engine,
            &MockEngine::sample_device(),
            SafeEjectOptions {
                release_safe,
                ..Default::default()
            },
        )
        .unwrap_err();
        let UnholdError::Busy {
            message,
            scan: Some(scan),
        } = err
        else {
            panic!("应保留系统拒绝弹出的原因和占用扫描");
        };
        assert_eq!(message, "device busy");
        assert!(scan.entries.is_empty());
        assert_eq!(
            engine.eject_calls.load(Ordering::SeqCst),
            if release_safe { 2 } else { 1 }
        );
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
            started_at: Some(42),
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
            locked_paths_truncated: false,
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        ..Default::default()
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
            started_at: Some(42),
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
            locked_paths_truncated: false,
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        ..Default::default()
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
                started_at: Some(42),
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
                locked_paths_truncated: false,
                raw_handles: vec![0x10],
            },
            LockEntry {
                pid: 1002,
                started_at: Some(42),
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
                locked_paths_truncated: false,
                raw_handles: vec![],
            },
        ],
        released_actions: Mutex::new(Vec::new()),
        ..Default::default()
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
            started_at: Some(42),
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
            locked_paths_truncated: false,
            raw_handles: vec![],
        }],
        released_actions: Mutex::new(Vec::new()),
        ..Default::default()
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

fn mock_busy(mode: AccessMode) -> MockEngine {
    MockEngine {
        busy_until_released: AtomicBool::new(true),
        entries: vec![LockEntry {
            pid: 1234,
            started_at: Some(42),
            ppid: None,
            name: "reader".into(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: false,
            access_mode: mode,
            risk: unhold_core::risk::assess_entry_risk(mode, 0, 0, 0, false),
            write_bytes_per_sec: 0,
            locked_paths: vec![PathBuf::from(r"E:\doc")],
            locked_paths_truncated: false,
            raw_handles: vec![1],
        }],
        ..Default::default()
    }
}

fn auto_eject(engine: &MockEngine) -> Result<EjectOutcome, UnholdError> {
    safe_eject_device(
        engine,
        &MockEngine::sample_device(),
        SafeEjectOptions {
            release_safe: true,
            force: false,
            probe_ms: 1,
        },
    )
}

#[test]
fn device_sample_populates_scan_even_without_process_writes() {
    let mut engine = mock_busy(AccessMode::Write);
    engine.active_write_bps = 8192;
    engine.in_flight_io = 2;
    let target = LockTarget::Device(MockEngine::sample_device());
    let scan = unhold_core::scan_with_activity(&engine, &target, 500).unwrap();
    assert_eq!((scan.device_write_bps, scan.in_flight_io), (8192, 2));
    assert_eq!(scan.entries[0].risk, RiskLevel::ActiveWrite);
    assert!(scan.probe_error.is_none());
}

#[test]
fn replacing_medium_during_scan_stops_before_release() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    engine.swap_after_scan = true;
    assert_eq!(auto_eject(&engine).unwrap_err().exit_code(), 5);
    assert!(engine.released_actions.lock().unwrap().is_empty());
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn failed_scan_blocks_retry_and_incomplete_eject_is_not_success() {
    for index in [0, 1] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.fail_scan = Some(index);
        assert!(auto_eject(&engine).is_err());
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
        assert_eq!(engine.released_actions.lock().unwrap().len(), index);
    }
    assert!(
        auto_eject(&MockEngine {
            incomplete_eject: true,
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn automatic_release_skips_unverified_holders_and_rechecks_between_processes() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    let mut second = engine.entries[0].clone();
    second.pid += 1;
    engine.entries.push(second);
    engine.entries[0].started_at = None;
    engine.entries[1].is_current_user = false;
    assert!(auto_eject(&engine).is_err());
    assert!(engine.released_actions.lock().unwrap().is_empty());

    let mut engine = mock_busy(AccessMode::ReadOnly);
    let mut second = engine.entries[0].clone();
    second.pid += 1;
    engine.entries.push(second);
    engine.later_entries = Some(mock_busy(AccessMode::Write).entries);
    engine.later_queue = Some(1);
    assert_eq!(auto_eject(&engine).unwrap_err().exit_code(), 3);
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        [(1234, ReleaseAction::GracefulClose)]
    );
}

#[test]
fn failed_probe_never_authorizes_release_or_retry() {
    for i in [0, 1] {
        let mut engine = mock_busy(AccessMode::Write);
        engine.fail_probe = Some(i);
        if i == 0 {
            engine.entries[0].write_bytes_per_sec = 4096;
        }
        let err = auto_eject(&engine).unwrap_err();
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
        if i == 0 {
            assert!(engine.released_actions.lock().unwrap().is_empty());
            assert_eq!(err.exit_code(), 3);
        }
    }
}

#[test]
fn second_scan_blocks_new_writer_with_pending_io() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    engine.later_queue = Some(1);
    engine.later_entries = Some(mock_busy(AccessMode::Write).entries);
    assert_eq!(auto_eject(&engine).unwrap_err().exit_code(), 3);
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn graceful_failure_never_detaches_and_unknown_never_auto_releases() {
    for mode in [AccessMode::ReadOnly, AccessMode::Unknown] {
        let mut engine = mock_busy(mode);
        engine.fail_release = true;
        assert!(auto_eject(&engine).is_err());
        let actions = engine.released_actions.lock().unwrap();
        if mode == AccessMode::Unknown {
            assert!(actions.is_empty())
        } else {
            assert_eq!(*actions, vec![(1234, ReleaseAction::GracefulClose)])
        }
    }
}

#[test]
fn deletion_requires_successful_release_and_clean_rescan() {
    use unhold_core::safe_delete_path;
    let file = std::env::temp_dir().join(format!("unhold-delete-test-{}", std::process::id()));
    std::fs::File::create_new(&file).unwrap();
    for trash in [true, false] {
        let mut failed = mock_busy(AccessMode::ReadOnly);
        failed.fail_scan = Some(1);
        assert!(safe_delete_path(&failed, &file, trash, true).is_err());
        assert!(file.exists());
        let mut cautious = mock_busy(AccessMode::Write);
        assert!(safe_delete_path(&cautious, &file, trash, true).is_err());
        assert!(cautious.released_actions.get_mut().unwrap().is_empty());
        assert!(file.exists());
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.fail_release = true;
        assert!(safe_delete_path(&engine, &file, trash, true).is_err());
        assert!(file.exists());
        engine.fail_release = false;
        assert!(safe_delete_path(&engine, &file, trash, true).is_err());
        assert!(file.exists());
        let mut writing = mock_busy(AccessMode::Write);
        writing.entries[0].risk = RiskLevel::ActiveWrite;
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.later_entries = Some(writing.entries);
        assert_eq!(
            safe_delete_path(&engine, &file, trash, true)
                .unwrap_err()
                .exit_code(),
            3
        );
        assert!(file.exists());
    }
    let mut engine = mock_busy(AccessMode::ReadOnly);
    engine.later_entries = Some(vec![]);
    safe_delete_path(&engine, &file, false, true).unwrap();
    assert!(!file.exists());
}

#[test]
fn drive_shorthand_never_expands_a_file_or_directory() {
    let engine = MockEngine::default();
    for root in ["e", "E:", r"E:\", "e:/"] {
        assert!(unhold_core::resolve_device(&engine, root).is_ok());
    }
    for path in [r"E:\Work\doc.txt", r"E:\Work", "E:relative"] {
        assert!(unhold_core::resolve_device(&engine, path).is_err());
    }
}

#[test]
fn manual_release_rechecks_process_target_and_activity() {
    let target = LockTarget::Device(MockEngine::sample_device());
    for case in 0..6 {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        let expected = engine.entries[0].clone();
        match case {
            0 => engine.entries.clear(),
            1 => engine.entries[0].started_at = Some(99),
            2 => engine.active_write_bps = 1000,
            3 => engine.entries[0].raw_handles.clear(),
            4 => engine.entries[0].locked_paths = vec![PathBuf::from("other.txt")],
            _ => engine.entries[0].access_mode = AccessMode::Write,
        }
        let result = unhold_core::release_checked(
            &engine,
            &target,
            &expected,
            ReleaseAction::CloseHandleOnly,
        );
        assert!(result.is_err());
        assert!(engine.released_actions.lock().unwrap().is_empty());
    }
}

#[test]
fn incomplete_scan_preserves_evidence_and_blocks_release_even_when_volume_is_idle() {
    for fail_probe in [None, Some(0)] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.incomplete_scan = true;
        engine.fail_probe = fail_probe;
        let scan = unhold_core::scan_with_activity(
            &engine,
            &LockTarget::Device(MockEngine::sample_device()),
            500,
        )
        .unwrap();
        assert_eq!(scan.entries.len(), 1);
        let reason = scan.probe_error.as_deref().unwrap();
        assert!(reason.contains("句柄查询超时"));
        assert_eq!(reason.contains("模拟采样失败"), fail_probe.is_some());
        assert!(unhold_core::require_idle(scan).is_err());
        assert!(auto_eject(&engine).is_err());
        assert!(engine.released_actions.lock().unwrap().is_empty());
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn unavailable_sampling_keeps_evidence_and_disallows_automatic_release() {
    let mut engine = mock_busy(AccessMode::Write);
    engine.fail_probe = Some(0);
    engine.entries[0].write_bytes_per_sec = 4096;
    let scan = unhold_core::scan_with_activity(
        &engine,
        &LockTarget::Device(MockEngine::sample_device()),
        500,
    )
    .unwrap();
    assert!(scan.probe_error.is_some());
    assert_eq!(scan.entries[0].write_bytes_per_sec, 4096);
    assert_eq!(scan.rate_label(), "未知");
    assert!(scan.has_active_write());
}

#[cfg(windows)]
mod windows_tests {
    use super::*;
    use std::fs;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};
    use unhold_core::windows::WindowsEngine;

    struct Fixture {
        child: Child,
        dir: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            for name in ["ready", "locked.txt"] {
                let _ = fs::remove_file(self.dir.join(name));
            }
            let _ = fs::remove_dir(&self.dir);
        }
    }

    impl Fixture {
        fn start(kind: &str, setup: &str, wait: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "unhold-{kind}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("locked.txt"), b"unhold").unwrap();
            let cmd = format!(
                "$ErrorActionPreference='Stop'; {setup}; [IO.File]::WriteAllText($env:UNHOLD_READY,'yes'); {wait}"
            );
            let child = Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
                .env("UNHOLD_READY", dir.join("ready"))
                .env("UNHOLD_FILE", dir.join("locked.txt"))
                .spawn()
                .expect("启动测试辅助进程失败");
            let mut fixture = Self { dir, child };
            let start = Instant::now();
            while !fixture.dir.join("ready").exists() {
                assert!(
                    fixture.child.try_wait().unwrap().is_none(),
                    "辅助进程提前退出"
                );
                assert!(
                    start.elapsed() < Duration::from_secs(12),
                    "等待辅助进程就绪超时"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            fixture
        }
    }

    fn timed_scan(target: LockTarget, secs: u64) -> ScanResult {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(WindowsEngine::new().scan(&target));
        });
        rx.recv_timeout(Duration::from_secs(secs))
            .expect("扫描超时或工作线程异常")
            .expect("扫描未完成，无法验证结果")
    }

    #[test]
    fn file_and_directory_both_find_locker() {
        let fixture = Fixture::start(
            "lock",
            "$fs=[IO.File]::Open($env:UNHOLD_FILE,'Open','ReadWrite','None')",
            "Start-Sleep -Seconds 30; $fs.Close()",
        );
        for target in [
            LockTarget::File(fixture.dir.join("locked.txt")),
            LockTarget::Directory(fixture.dir.clone()),
        ] {
            let scan = timed_scan(target, 5);
            assert!(
                scan.entries.iter().any(|e| e.pid == fixture.child.id()),
                "未检测到持锁进程，跳过了 {} 个进程",
                scan.inaccessible_process_count
            );
        }
    }

    #[test]
    fn blocking_pipe_does_not_stall_scan() {
        let setup = format!(
            "$p=New-Object System.IO.Pipes.NamedPipeServerStream('unhold-pipe-{}',[System.IO.Pipes.PipeDirection]::InOut,1)",
            std::process::id()
        );
        let fixture = Fixture::start("pipe", &setup, "$p.WaitForConnection()");
        timed_scan(LockTarget::Directory(fixture.dir.clone()), 3);
    }
}
