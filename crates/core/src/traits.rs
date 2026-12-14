use crate::model::{
    EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction, RemovableDevice,
    RepairOutcome, ScanResult, UnholdError,
};

pub trait DeviceProvider: Send + Sync {
    fn list_removable_devices(&self) -> Result<Vec<RemovableDevice>, UnholdError>;
}

pub trait LockScanner: Send + Sync {
    /// 扫描单个文件、文件夹或整个挂载卷的占用情况
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError>;
}

pub trait IoActivityProbe: Send + Sync {
    /// 采样 duration_ms（默认 500ms）内设备的真实写入字节速率与队列深度
    fn probe_device_write(
        &self,
        device: &RemovableDevice,
        duration_ms: u64,
    ) -> Result<IoProbeSample, UnholdError>;

    /// 批量采样多个设备的写入速率与在途 I/O（共享同一采样窗口，避免串行等待）
    fn probe_devices_write(
        &self,
        devices: &[RemovableDevice],
        duration_ms: u64,
    ) -> Vec<Result<IoProbeSample, UnholdError>> {
        devices
            .iter()
            .map(|d| self.probe_device_write(d, duration_ms))
            .collect()
    }
}

pub trait ProcessReleaser: Send + Sync {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError>;
}

pub trait VolumeEjector: Send + Sync {
    /// 仅将目标设备内存缓存刷入物理磁盘（不卸载），用于「等待落盘完成后自动弹出」
    fn flush_device_cache(&self, _device: &RemovableDevice) -> Result<(), UnholdError> {
        Ok(())
    }

    /// 强制刷盘 → 锁卷/卸载 → 硬件弹出/安全断电
    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError>;
}

pub trait DiskRepairer: Send + Sync {
    /// 对外置存储设备执行文件系统检查与安全修复（fast = true 启用各文件系统官方快速安全参数）
    fn repair_device(
        &self,
        device: &RemovableDevice,
        fast: bool,
    ) -> Result<RepairOutcome, UnholdError>;
}
