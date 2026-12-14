pub mod eject;
pub mod io_probe;
pub mod proc_scan;
pub mod release;
pub mod repair;
pub mod udisks;

use crate::model::{
    EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction, RemovableDevice,
    RepairOutcome, ScanResult, UnholdError,
};
use crate::traits::{
    DeviceProvider, DiskRepairer, IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector,
};

/// Linux 平台核心引擎实现（统信 UOS / 银河麒麟 / 主流发行版，默认免 root 完整可用）
#[derive(Debug, Default, Clone)]
pub struct LinuxEngine;

impl LinuxEngine {
    pub fn new() -> Self {
        Self
    }
}

impl DeviceProvider for LinuxEngine {
    fn list_removable_devices(&self) -> Result<Vec<RemovableDevice>, UnholdError> {
        udisks::list_removable_devices()
    }
}

impl LockScanner for LinuxEngine {
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError> {
        proc_scan::scan_target(target)
    }
}

impl IoActivityProbe for LinuxEngine {
    fn probe_device_write(
        &self,
        device: &RemovableDevice,
        duration_ms: u64,
    ) -> Result<IoProbeSample, UnholdError> {
        io_probe::probe_device_write(device, duration_ms)
    }

    fn probe_devices_write(
        &self,
        devices: &[RemovableDevice],
        duration_ms: u64,
    ) -> Vec<Result<IoProbeSample, UnholdError>> {
        io_probe::probe_devices_write(devices, duration_ms)
    }
}

impl ProcessReleaser for LinuxEngine {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
        release::release_entry(entry, action)
    }
}

impl VolumeEjector for LinuxEngine {
    fn flush_device_cache(&self, device: &RemovableDevice) -> Result<(), UnholdError> {
        eject::flush_device_cache(device)
    }

    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
        eject::flush_and_eject(device)
    }
}

impl DiskRepairer for LinuxEngine {
    fn repair_device(
        &self,
        device: &RemovableDevice,
        fast: bool,
    ) -> Result<RepairOutcome, UnholdError> {
        repair::repair_device(device, fast)
    }
}
