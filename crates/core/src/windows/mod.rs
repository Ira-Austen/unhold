pub mod device;
pub mod eject;
pub mod io_probe;
pub mod release;
pub mod repair;
pub mod scanner;

use crate::model::{
    EjectOutcome, IoProbeSample, LockEntry, LockTarget, ReleaseAction, RemovableDevice,
    RepairOutcome, ScanResult, UnholdError,
};
use crate::traits::{
    DeviceProvider, DiskRepairer, IoActivityProbe, LockScanner, ProcessReleaser, VolumeEjector,
};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process};

/// Windows 平台核心引擎实现（兼容 Win7 SP1 / Win10 / Win11，x64 & x86）
#[derive(Debug, Default, Clone)]
pub struct WindowsEngine;

impl WindowsEngine {
    pub fn new() -> Self {
        Self
    }
}

impl DeviceProvider for WindowsEngine {
    fn list_removable_devices(&self) -> Result<Vec<RemovableDevice>, UnholdError> {
        device::list_removable_devices()
    }
}

impl LockScanner for WindowsEngine {
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError> {
        scanner::scan_target(target)
    }
}

impl IoActivityProbe for WindowsEngine {
    fn probe_device_write(
        &self,
        device: &RemovableDevice,
        duration_ms: u64,
    ) -> Result<IoProbeSample, UnholdError> {
        io_probe::probe_device_write(device, duration_ms)
    }
}

impl ProcessReleaser for WindowsEngine {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError> {
        release::release_entry(entry, action)
    }
}

impl VolumeEjector for WindowsEngine {
    fn flush_device_cache(&self, device: &RemovableDevice) -> Result<(), UnholdError> {
        eject::flush_device_cache(device)
    }

    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError> {
        eject::flush_and_eject(device)
    }
}

impl DiskRepairer for WindowsEngine {
    fn repair_device(
        &self,
        device: &RemovableDevice,
        fast: bool,
    ) -> Result<RepairOutcome, UnholdError> {
        repair::repair_device(device, fast)
    }
}

/// RAII Win32 句柄包装，避免任何分支提前返回导致句柄泄漏
pub(crate) struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_invalid() || handle == INVALID_HANDLE_VALUE || handle.0.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn from_wide_null(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 标准化盘符字符串，如 "E:\\" / "e:" -> "E:"
pub(crate) fn extract_drive_id(input: &str) -> Option<String> {
    let clean = input.trim().trim_start_matches(r"\\?\").trim_start_matches(r"\\.\");
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// 将 "E:" 转换为卷设备路径 "\\\\.\\E:"
pub(crate) fn volume_device_path(drive_id: &str) -> String {
    let id = extract_drive_id(drive_id).unwrap_or_else(|| drive_id.to_string());
    format!(r"\\.\{id}")
}

/// 检测 32 位程序是否运行在 64 位 Windows (WoW64) 环境下
pub fn is_running_under_wow64() -> bool {
    let mut is_wow64 = windows::core::BOOL(0);
    unsafe {
        if IsWow64Process(GetCurrentProcess(), &mut is_wow64).is_ok() {
            is_wow64.as_bool()
        } else {
            false
        }
    }
}
