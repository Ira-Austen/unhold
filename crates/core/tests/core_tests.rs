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
    sibling_entries: Vec<LockEntry>,
    other_disk_entries: Option<Vec<LockEntry>>,
    fail_release: bool,
    fail_probe: Option<usize>,
    fail_scan: Option<usize>,
    incomplete_scan: bool,
    swap_after_scan: Option<usize>,
    incomplete_eject: bool,
    probes: AtomicUsize,
    scans: AtomicUsize,
    later_entries: Option<Vec<LockEntry>>,
    clear_from_scan: Option<usize>,
    later_queue: Option<u64>,
    busy_until_released: AtomicBool,
    active_write_bps: u64,
    in_flight_io: u64,
    entries: Vec<LockEntry>,
    released_actions: Mutex<Vec<(u32, ReleaseAction)>>,
    eject_calls: AtomicUsize,
    /// 模拟卸载初期内核/gvfs 挂载引用短暂未归零，前 N 次 eject 返回 Busy 后成功
    transient_busy_ejects: AtomicUsize,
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
        if self
            .swap_after_scan
            .is_some_and(|n| self.scans.load(Ordering::SeqCst) >= n)
        {
            device.identity = Some("replacement".into());
        }
        if self.sibling_write_bps.is_some() {
            let mut sibling = device.clone();
            sibling.id = "F:".into();
            sibling.display_name = "TEST USB (F:)".into();
            sibling.mount_points = vec![PathBuf::from(r"F:\")];
            return Ok(vec![device, sibling]);
        }
        if self.other_disk_entries.is_some() {
            let mut other = device.clone();
            other.id = "G:".into();
            other.display_name = "OTHER (G:)".into();
            other.block_device = Some(r"\\.\PhysicalDrive10".into());
            other.mount_points = vec![PathBuf::from(r"G:\")];
            return Ok(vec![device, other]);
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
            entries: if let (LockTarget::Multiple(paths), Some(entries)) =
                (target, &self.other_disk_entries)
            {
                assert_eq!(paths, &[PathBuf::from(r"G:\")]);
                entries.clone()
            } else if matches!(target, LockTarget::Device(d) if d.id == "F:") {
                self.sibling_entries.clone()
            } else if self.clear_from_scan.is_some_and(|n| index >= n) {
                vec![]
            } else if index > 0 {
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
            inaccessible_pids: vec![],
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
        let call_num = self.eject_calls.fetch_add(1, Ordering::SeqCst);
        let transient = self.transient_busy_ejects.load(Ordering::SeqCst);
        if self.busy_until_released.load(Ordering::SeqCst) || call_num < transient {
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
fn busy_sibling_reports_its_own_holders_without_releasing_them_as_primary() {
    let mut entry = mock_busy(AccessMode::ReadOnly).entries.remove(0);
    entry.locked_paths = vec![PathBuf::from(r"F:\doc")];
    let engine = MockEngine {
        sibling_write_bps: Some(0),
        sibling_entries: vec![entry.clone()],
        busy_until_released: AtomicBool::new(true),
        ..Default::default()
    };
    let Err(UnholdError::Busy {
        scan: Some(scan), ..
    }) = auto_eject(&engine)
    else {
        panic!("应返回同一物理盘上仍有占用的分区");
    };
    assert_eq!(scan.target, "TEST USB (F:)");
    assert_eq!(scan.entries, vec![entry]);
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
    assert!(engine.released_actions.lock().unwrap().is_empty());
}

#[test]
fn multiple_volumes_recheck_the_primary_and_stop_on_media_change() {
    for (active_write_bps, swap_after_scan, exit_code) in [(128, None, 3), (0, Some(1), 5)] {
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
            if release_safe { 4 } else { 1 }
        );
    }
}

#[test]
fn transient_busy_without_visible_holders_retries_without_releasing_processes() {
    let engine = MockEngine {
        transient_busy_ejects: AtomicUsize::new(2),
        ..Default::default()
    };
    assert!(auto_eject(&engine).unwrap().powered_off);
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 3);
    assert!(engine.released_actions.lock().unwrap().is_empty());
}

#[test]
fn retry_without_visible_holders_rechecks_medium_and_activity() {
    for (swap_after_scan, fail_probe) in [(Some(3), None), (None, Some(2))] {
        let engine = MockEngine {
            transient_busy_ejects: AtomicUsize::new(2),
            swap_after_scan,
            fail_probe,
            ..Default::default()
        };
        assert!(auto_eject(&engine).is_err());
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 2);
        assert!(engine.released_actions.lock().unwrap().is_empty());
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
    engine.swap_after_scan = Some(1);
    assert_eq!(auto_eject(&engine).unwrap_err().exit_code(), 5);
    assert!(engine.released_actions.lock().unwrap().is_empty());
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn replacing_medium_between_release_passes_spares_new_holder() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    engine.swap_after_scan = Some(2);
    let mut other = engine.entries[0].clone();
    other.pid = 5678;
    other.name = "other".into();
    engine.later_entries = Some(vec![other]);

    assert!(matches!(auto_eject(&engine), Err(UnholdError::NotFound(_))));
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![(1234, ReleaseAction::GracefulClose)]
    );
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
fn document_editors_are_never_closed_by_automatic_eject() {
    for (name, exe, app) in [
        ("wps", None, "WPS"),
        ("ET.EXE", None, "WPS"),
        ("wpp", None, "WPS"),
        (
            "worker",
            Some("/opt/kingsoft/wps-office/office6/wps"),
            "WPS",
        ),
        ("winword.exe", None, "Word"),
        ("EXCEL", None, "Excel"),
        ("POWERPNT.EXE", None, "PowerPoint"),
        ("soffice.bin", None, "LibreOffice"),
        ("Notepad.EXE", None, "记事本"),
        ("notepad++.exe", None, "Notepad++"),
        ("deepin-editor", None, "文本编辑器"),
        ("worker", Some("/usr/bin/deepin-editor"), "文本编辑器"),
        ("gnome-text-edit", None, "文本编辑器"),
        ("gedit", None, "gedit"),
        ("Code.exe", None, "VS Code"),
    ] {
        for mode in [AccessMode::ReadOnly, AccessMode::Write] {
            let mut engine = mock_busy(mode);
            engine.entries[0].name = name.into();
            engine.entries[0].exe_path = exe.map(PathBuf::from);
            assert_eq!(unhold_core::office::app_name(&engine.entries[0]), Some(app));
            assert_eq!(
                unhold_core::risk::recommended_action(&engine.entries[0]),
                None
            );
            let result = safe_eject_device(
                &engine,
                &MockEngine::sample_device(),
                SafeEjectOptions {
                    release_safe: true,
                    force: true,
                    probe_ms: 1,
                },
            );
            assert!(
                matches!(result, Err(UnholdError::Busy { scan: Some(s), .. })
                if s.entries == engine.entries)
            );
            assert!(engine.released_actions.lock().unwrap().is_empty());
            assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn office_protection_does_not_block_release_of_other_programs() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    let mut wps = engine.entries[0].clone();
    wps.name = "wps.exe".into();
    wps.pid = 2000;
    engine.entries.push(wps.clone());
    engine.later_entries = Some(vec![wps]);
    engine.transient_busy_ejects = AtomicUsize::new(5);
    assert!(matches!(auto_eject(&engine), Err(UnholdError::Busy { .. })));
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        [(1234, ReleaseAction::GracefulClose)]
    );
}

#[test]
fn automatic_eject_spares_programs_using_another_external_disk() {
    let mut engine = mock_busy(AccessMode::ReadOnly);
    let mut other = mock_busy(AccessMode::Write).entries.remove(0);
    other.locked_paths = vec![PathBuf::from(r"G:\copy")];
    engine.other_disk_entries = Some(vec![other.clone()]);
    assert!(matches!(auto_eject(&engine), Err(UnholdError::Busy { .. })));
    assert!(engine.released_actions.lock().unwrap().is_empty());

    other.pid += 1;
    engine.other_disk_entries = Some(vec![other]);
    assert!(auto_eject(&engine).is_ok());
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        [(1234, ReleaseAction::GracefulClose)]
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
        let mut editor = mock_busy(AccessMode::ReadOnly);
        editor.entries[0].name = "deepin-editor".into();
        editor.entries[0].locked_paths = vec![file.clone()];
        assert!(safe_delete_path(&editor, &file, trash, true).is_err());
        assert!(editor.released_actions.get_mut().unwrap().is_empty());
        assert!(file.exists());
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
fn manual_release_rechecks_ownership_from_the_callers_perspective() {
    let target = LockTarget::Device(MockEngine::sample_device());
    for action in [ReleaseAction::GracefulClose, ReleaseAction::ForceTerminate] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.entries[0].user = Some("uid:1000".into());
        let mut elevated = engine.entries[0].clone();
        elevated.is_current_user = false;
        unhold_core::release_checked(&engine, &target, &elevated, action).unwrap();
        assert_eq!(
            *engine.released_actions.lock().unwrap(),
            vec![(1234, action)]
        );
        assert!(!elevated.same_process_holder(&engine.entries[0]));
        elevated.user = Some("uid:1001".into());
        assert!(!engine.entries[0].same_process_holder(&elevated));
        for user in [None, Some("uid:unknown"), Some("S-1-5-18")] {
            elevated.user = user.map(String::from);
            engine.entries[0].user.clone_from(&elevated.user);
            assert!(!engine.entries[0].same_process_holder(&elevated));
        }
    }
}

#[test]
fn manual_editor_close_rechecks_document_paths_and_owner() {
    let target = LockTarget::Device(MockEngine::sample_device());
    for case in 0..6 {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.entries[0].name = "deepin-editor".into();
        engine.entries[0].locked_paths = vec!["/disk/a.txt".into()];
        let mut expected = engine.entries[0].clone();
        match case {
            0 => engine.entries[0].locked_paths = vec!["/disk/b.txt".into()],
            1 => engine.entries[0].locked_paths_truncated = true,
            2 => expected.locked_paths_truncated = true,
            3 => {
                expected.is_current_user = false;
                engine.entries[0].is_current_user = false;
            }
            4 => {
                expected.locked_paths.clear();
                engine.entries[0].locked_paths.clear();
            }
            _ => {}
        }
        let result =
            unhold_core::release_checked(&engine, &target, &expected, ReleaseAction::GracefulClose);
        assert_eq!(result.is_ok(), case == 5);
        assert_eq!(
            engine.released_actions.lock().unwrap().len(),
            usize::from(case == 5)
        );
    }
}

#[test]
fn manual_release_rechecks_process_target_and_activity() {
    let target = LockTarget::Device(MockEngine::sample_device());
    for case in 0..7 {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        let expected = engine.entries[0].clone();
        match case {
            0 => engine.entries.clear(),
            1 => engine.entries[0].started_at = Some(99),
            2 => engine.active_write_bps = 1000,
            3 => engine.entries[0].raw_handles.clear(),
            4 => engine.entries[0].locked_paths = vec![PathBuf::from("other.txt")],
            5 => engine.entries[0].raw_handles = vec![2],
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

    // 同一进程在同目标下动态切换占用文件时，优雅退出/强制结束不应误报“身份已变化”
    let mut engine = mock_busy(AccessMode::ReadOnly);
    let expected = engine.entries[0].clone();
    engine.entries[0].locked_paths = vec![PathBuf::from(r"E:\other.txt")];
    assert!(
        unhold_core::release_checked(&engine, &target, &expected, ReleaseAction::GracefulClose)
            .is_ok()
    );
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![(1234, ReleaseAction::GracefulClose)]
    );

    // 但 PID 复用（started_at 变化）或静默升级为 Write 时仍必须拦截
    let mut reused = mock_busy(AccessMode::ReadOnly);
    reused.entries[0].started_at = Some(99);
    assert!(
        unhold_core::release_checked(&reused, &target, &expected, ReleaseAction::GracefulClose)
            .is_err()
    );
    let escalated = mock_busy(AccessMode::Write);
    assert!(
        unhold_core::release_checked(&escalated, &target, &expected, ReleaseAction::GracefulClose)
            .is_err()
    );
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

#[test]
fn safe_eject_waits_for_reopened_files_without_releasing_the_new_instance() {
    for clear_from_scan in [Some(3), None] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        let mut replacement = engine.entries[0].clone();
        replacement.pid = 5678;
        replacement.started_at = Some(100);
        engine.later_entries = Some(vec![replacement]);
        engine.clear_from_scan = clear_from_scan;
        let result = auto_eject(&engine);
        if clear_from_scan.is_some() {
            assert!(result.unwrap().powered_off);
            assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 2);
        } else {
            let UnholdError::Busy { message, scan } = result.unwrap_err() else {
                panic!("持续占用时必须保留失败原因");
            };
            assert!(message.contains("PID 5678"));
            assert_eq!(scan.unwrap().entries[0].pid, 5678);
            assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
        }
        assert_eq!(
            *engine.released_actions.lock().unwrap(),
            vec![(1234, ReleaseAction::GracefulClose)]
        );
    }
}

#[test]
fn safe_eject_does_not_label_older_or_other_users_holders_as_restarts() {
    for (started_at, own) in [(Some(20), true), (Some(100), false), (None, true)] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.transient_busy_ejects.store(10, Ordering::SeqCst);
        engine.later_entries = Some(vec![LockEntry {
            pid: 5678,
            started_at,
            is_current_user: own,
            user: (!own).then(|| "uid:1001".into()),
            ..engine.entries[0].clone()
        }]);
        let Err(UnholdError::Busy { message, .. }) = auto_eject(&engine) else {
            panic!("其他占用应保留设备忙的提示");
        };
        assert!(!message.contains("新实例"));
        assert_eq!(engine.released_actions.lock().unwrap().len(), 1);
    }
}

#[test]
fn safe_eject_stops_if_medium_or_activity_is_uncertain_during_restart_wait() {
    for (swap_after_scan, fail_probe) in [(Some(3), None), (None, Some(2))] {
        let mut engine = mock_busy(AccessMode::ReadOnly);
        engine.later_entries = Some(vec![LockEntry {
            pid: 5678,
            started_at: Some(100),
            ..engine.entries[0].clone()
        }]);
        engine.clear_from_scan = Some(2);
        engine.swap_after_scan = swap_after_scan;
        engine.fail_probe = fail_probe;
        let err = auto_eject(&engine).unwrap_err();
        if swap_after_scan.is_some() {
            assert!(matches!(err, UnholdError::NotFound(_)));
        } else {
            assert!(
                matches!(err, UnholdError::Busy { message, .. } if message.contains("模拟采样失败"))
            );
        }
        assert_eq!(engine.scans.load(Ordering::SeqCst), 3);
        assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 1);
        assert_eq!(engine.released_actions.lock().unwrap().len(), 1);
    }
}

#[test]
fn safe_eject_releases_parent_before_child_and_retries_transient_unmount_busy() {
    let parent = LockEntry {
        pid: 3000,
        started_at: Some(10),
        ppid: Some(1),
        name: "app_main".into(),
        exe_path: None,
        user: None,
        is_current_user: true,
        is_system_critical: false,
        access_mode: AccessMode::ReadOnly,
        risk: RiskLevel::Safe,
        write_bytes_per_sec: 0,
        locked_paths: vec![PathBuf::from(r"E:\a.txt")],
        locked_paths_truncated: false,
        raw_handles: vec![],
    };
    let mut child = parent.clone();
    child.pid = 2000; // 刻意给子进程更小 PID，验证不会按 PID 升序先杀子进程
    child.ppid = Some(3000);
    child.name = "app_worker".into();

    let engine = MockEngine {
        busy_until_released: AtomicBool::new(true),
        entries: vec![child, parent],
        // 第 1 轮扫描返回 [child, parent]，后续扫描模拟释放后挂载点已空闲
        later_entries: Some(vec![]),
        // 前 3 次 eject 返回 Busy（首次 + 释放后第 1 次 + 第 2 次短退避），第 4 次成功
        transient_busy_ejects: AtomicUsize::new(3),
        ..Default::default()
    };

    let outcome = auto_eject(&engine).expect("释放后短暂卸载遇阻应自动退避重试并成功弹出");
    assert!(outcome.powered_off);
    assert_eq!(
        *engine.released_actions.lock().unwrap(),
        vec![(3000, ReleaseAction::GracefulClose)]
    );
    assert_eq!(engine.eject_calls.load(Ordering::SeqCst), 4);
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
