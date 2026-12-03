use crate::model::{
    EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction, RemovableDevice, ScanResult,
    UnholdError,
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
}

pub trait ProcessReleaser: Send + Sync {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError>;
}

pub trait VolumeEjector: Send + Sync {
    /// 强制刷盘 → 锁卷/卸载 → 硬件弹出/安全断电
    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError>;
}
