use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// 可移动设备类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    UsbFlash,
    ExternalDisk,
    OpticalDrive,
    CardReader,
    Unknown,
}

impl DeviceKind {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::UsbFlash => "U 盘",
            Self::ExternalDisk => "移动硬盘",
            Self::OpticalDrive => "光驱",
            Self::CardReader => "读卡器",
            Self::Unknown => "外置存储",
        }
    }
}

/// 可移动存储设备信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovableDevice {
    /// Win: 卷 GUID/盘符 (如 "E:"); Linux: UDisks2 ObjectPath 或 /dev/sdX
    pub id: String,
    /// 卷序列号或介质检测时间，用于防止热插拔后误操作新盘
    #[serde(default)]
    pub identity: Option<String>,
    /// 卷标 + 型号，如 "KINGSTON (E:)"
    pub display_name: String,
    /// 挂载路径列表（Linux 多分区移动硬盘可能有多个挂载点）
    pub mount_points: Vec<PathBuf>,
    /// Linux: "sdb", Win: "\\\\.\\PhysicalDrive2"
    pub block_device: Option<String>,
    /// 文件系统类型，如 "exFAT" / "NTFS" / "FAT32" / "ext4"
    #[serde(default)]
    pub file_system: Option<String>,
    /// 硬件厂商与型号，如 "Kingston DataTraveler 3.0"
    #[serde(default)]
    pub model: Option<String>,
    pub kind: DeviceKind,
    pub total_bytes: u64,
    pub available_bytes: u64,
    /// 是否为只读卷或只读介质（如 CD-ROM / DVD-ROM / 挂载 ISO / 写保护卡）
    #[serde(default)]
    pub is_read_only: bool,
    /// 是否支持物理弹仓（如光驱）
    pub can_eject_media: bool,
    /// Windows 表示支持系统安全移除，Linux 表示支持 UDisks2 断电。
    pub can_power_off: bool,
}

impl RemovableDevice {
    pub fn same_medium(&self, other: &Self) -> bool {
        self.id == other.id
            && self.block_device == other.block_device
            && self.identity == other.identity
            && self.kind == other.kind
            && self.mount_points == other.mount_points
            && (self.identity.is_some()
                || (self.display_name == other.display_name
                    && self.total_bytes == other.total_bytes))
    }

    pub fn operation_key(&self) -> &str {
        self.block_device.as_deref().unwrap_or(&self.id)
    }

    pub fn is_read_only_optical(&self) -> bool {
        self.kind == DeviceKind::OpticalDrive
            && self.total_bytes > 0
            && (self.is_read_only || self.available_bytes == 0)
    }

    /// 是否具备可按“已用 / 总容量”展示的已挂载可写空间统计
    pub fn has_usage_ratio(&self) -> bool {
        self.total_bytes > 0 && !self.mount_points.is_empty() && !self.is_read_only_optical()
    }

    pub fn used_bytes(&self) -> u64 {
        if self.total_bytes == 0 || self.mount_points.is_empty() {
            return 0;
        }
        self.total_bytes
            .saturating_sub(self.available_bytes.min(self.total_bytes))
    }

    pub fn usage_ratio(&self) -> f32 {
        if !self.has_usage_ratio() {
            0.0
        } else {
            (self.used_bytes() as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
        }
    }

    /// 面向 UI 与 CLI 的统一容量文案（区分无介质、未挂载、只读光盘与普通读写卷）
    pub fn space_summary_zh(&self) -> String {
        if self.total_bytes == 0 {
            if self.kind == DeviceKind::OpticalDrive {
                "无光盘或未就绪".into()
            } else {
                "未挂载或无介质".into()
            }
        } else if self.mount_points.is_empty() {
            format!("未挂载 · 总容量 {}", format_bytes(self.total_bytes))
        } else if self.is_read_only_optical() {
            format!("光盘容量 {}（只读）", format_bytes(self.total_bytes))
        } else {
            format!(
                "已用 {} / {}",
                format_bytes(self.used_bytes()),
                format_bytes(self.total_bytes)
            )
        }
    }
}

/// 扫描目标
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LockTarget {
    File(PathBuf),
    Directory(PathBuf),
    Multiple(Vec<PathBuf>),
    Device(RemovableDevice),
}

impl LockTarget {
    /// 展示名称可能重复，重用扫描结果必须核对介质或完整路径。
    pub fn same_target(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Device(a), Self::Device(b)) => a.same_medium(b),
            (Self::File(a), Self::File(b)) | (Self::Directory(a), Self::Directory(b)) => a == b,
            (Self::Multiple(a), Self::Multiple(b)) => a == b,
            _ => false,
        }
    }

    pub fn from_path(path: impl AsRef<Path>) -> Self {
        let p = path.as_ref().to_path_buf();
        if p.is_dir() {
            Self::Directory(p)
        } else {
            Self::File(p)
        }
    }

    pub fn from_paths(mut paths: Vec<PathBuf>) -> Self {
        let mut seen = std::collections::HashSet::new();
        paths.retain(|p| seen.insert(p.clone()));
        if paths.len() == 1 {
            Self::from_path(paths.remove(0))
        } else {
            Self::Multiple(paths)
        }
    }

    /// 多目标扫描必须覆盖全部输入。路径缺失时中止，避免把部分结果当成完整结果。
    pub(crate) fn validate_multiple(&self) -> Result<(), UnholdError> {
        let Self::Multiple(paths) = self else {
            return Ok(());
        };
        if paths.is_empty() {
            return Err(UnholdError::NotFound("空目标".into()));
        }
        for path in paths {
            match path.try_exists() {
                Ok(true) => {}
                Ok(false) => return Err(UnholdError::NotFound(path.display().to_string())),
                Err(err) => {
                    return Err(UnholdError::System(format!(
                        "无法检查 {}，{err}",
                        path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::File(p) | Self::Directory(p) => p.display().to_string(),
            Self::Multiple(paths) => match paths.as_slice() {
                [] => "空目标".into(),
                [only] => only.display().to_string(),
                [first, ..] => {
                    let name = first
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| first.display().to_string());
                    format!("{} 等 {} 个目标", name, paths.len())
                }
            },
            Self::Device(d) => d.display_name.clone(),
        }
    }

    pub fn root_paths(&self) -> Vec<PathBuf> {
        match self {
            Self::File(p) | Self::Directory(p) => vec![p.clone()],
            Self::Multiple(paths) => paths.clone(),
            Self::Device(d) => d.mount_points.clone(),
        }
    }
}

/// 句柄/进程对目标的访问方式
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AccessMode {
    WorkingDir,
    ReadOnly,
    MemoryMapped,
    Unknown,
    Write,
}

impl AccessMode {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::WorkingDir => "目录停留 (CWD)",
            Self::ReadOnly => "只读句柄",
            Self::MemoryMapped => "内存映射",
            Self::Write => "写入句柄",
            Self::Unknown => "未知访问",
        }
    }

    /// 合并同一进程的多个访问模式，保留最高风险的模式
    pub fn merge(self, other: Self) -> Self {
        self.max(other)
    }
}

/// 综合风险等级（决定 UI 颜色与按钮策略）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    /// 绿色：仅目录停留或只读句柄，且无写入流量
    Safe,
    /// 黄色：含写权限句柄或系统关键进程（如 explorer），但当前无写入流量
    Caution,
    /// 红色高危：检测到持续写入流量或在途 I/O，严禁一键强杀
    ActiveWrite,
}

impl RiskLevel {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Safe => "安全可释放",
            Self::Caution => "谨慎处理",
            Self::ActiveWrite => "正在写入 (高危)",
        }
    }
}

/// 单条进程占用记录
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    pub pid: u32,
    /// 同一系统内用于区分 PID 复用的进程创建时间
    #[serde(default)]
    pub started_at: Option<u64>,
    pub ppid: Option<u32>,
    /// 进程名，如 "wps.exe" / "bash"
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub user: Option<String>,
    pub is_current_user: bool,
    /// 如 explorer.exe / csrss.exe / systemd 等，禁止直接强杀
    pub is_system_critical: bool,
    pub access_mode: AccessMode,
    pub risk: RiskLevel,
    /// 进程级实时写入速率 (Bytes/s)
    pub write_bytes_per_sec: u64,
    /// 命中的具体文件路径列表（最多截断展示前 N 条）
    pub locked_paths: Vec<PathBuf>,
    /// 是否因达到单进程路径记录上限而被截断
    #[serde(default)]
    pub locked_paths_truncated: bool,
    /// Win 句柄值或 Linux fd 编号（供进阶单句柄操作）
    pub raw_handles: Vec<u64>,
}

impl LockEntry {
    pub fn linux_uid(&self) -> Option<u32> {
        self.user.as_deref()?.strip_prefix("uid:")?.parse().ok()
    }

    /// 仅用于识别疑似重启和避免重复操作，不能用于授权释放。
    pub fn same_program(&self, other: &Self) -> bool {
        self.user == other.user
            && self.is_current_user == other.is_current_user
            && match (&self.exe_path, &other.exe_path) {
                (Some(a), Some(b)) => a == b,
                _ => self.name.eq_ignore_ascii_case(&other.name),
            }
    }

    /// 核验是否为同一操作系统进程实例且风险权限未静默升级（用于安全结束进程/关闭窗口）。
    /// 允许进程在同目标下动态打开/关闭具体文件，避免因 `locked_paths` 瞬时波动误报“身份已变化”。
    pub fn same_process_holder(&self, expected: &Self) -> bool {
        self.pid == expected.pid
            && self.name == expected.name
            && self.started_at.is_some()
            && self.started_at == expected.started_at
            && self.exe_path == expected.exe_path
            && self.user == expected.user
            && self.is_system_critical == expected.is_system_critical
            // 提权助手以 root 为参照。仅当本次复核确认相同 UID 属于本人时接受视角变化。
            && (self.is_current_user == expected.is_current_user
                || (self.is_current_user && self.linux_uid().is_some()))
            && self.access_mode != AccessMode::Unknown
            && (expected.access_mode == AccessMode::Write || self.access_mode != AccessMode::Write)
    }

    /// 核验占用文件路径集合完全未变（用于单句柄精准断开等强一致场景）。
    pub(crate) fn same_locked_paths(&self, expected: &Self) -> bool {
        self.locked_paths.len() == expected.locked_paths.len()
            && self
                .locked_paths
                .iter()
                .all(|path| expected.locked_paths.contains(path))
    }
}

/// 扫描结果汇总
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
    pub entries: Vec<LockEntry>,
    /// 目标设备实时写入速率 (Bytes/s)
    pub device_write_bps: u64,
    /// 设备未完成在途 I/O 数量
    pub in_flight_io: u64,
    /// 因无管理员/root 权限跳过扫描的进程数
    pub inaccessible_process_count: u32,
    /// 仅用于本地刷新时核对深度记录，避免将无关进程的 PID 写入 CLI 输出。
    #[serde(skip)]
    pub inaccessible_pids: Vec<u32>,
    pub scan_duration_ms: u64,
}

impl ScanResult {
    pub fn rate_label(&self) -> String {
        if self.probe_error.is_some() {
            "未知".into()
        } else {
            format_rate(self.device_write_bps)
        }
    }

    pub fn has_active_write(&self) -> bool {
        self.device_write_bps > 0
            || self.in_flight_io > 0
            || self
                .entries
                .iter()
                .any(|e| e.risk == RiskLevel::ActiveWrite)
    }

    pub fn highest_risk(&self) -> RiskLevel {
        if self.has_active_write() {
            return RiskLevel::ActiveWrite;
        }
        self.entries
            .iter()
            .map(|e| e.risk)
            .max()
            .unwrap_or(RiskLevel::Safe)
            .max(if self.probe_error.is_some() {
                RiskLevel::Caution
            } else {
                RiskLevel::Safe
            })
    }
}

/// 写流量采样结果
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct IoProbeSample {
    pub write_bytes_per_sec: u64,
    pub in_flight_io: u64,
    pub sample_duration_ms: u64,
    /// Linux `/proc/meminfo` 中系统待落盘脏页总量（Dirty + Writeback，字节）
    pub pending_dirty_bytes: u64,
}

impl IoProbeSample {
    pub fn is_active(&self) -> bool {
        self.write_bytes_per_sec > 0 || self.in_flight_io > 0
    }
}

/// 核心扫描器运行期诊断快照（仅内存统计，默认不落盘）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerDiagnostics {
    pub resolver_slots: usize,
    pub active_workers: usize,
    pub retired_workers: usize,
    pub max_retired_workers: usize,
    pub total_handle_timeouts: u64,
    pub total_pool_exhausted: u64,
}

/// 磁盘扫描与文件系统修复结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairOutcome {
    pub device_id: String,
    pub repaired: bool,
    /// Windows 普通权限下拉起独立提权控制台执行 chkdsk 时为 true
    pub launched_external: bool,
    pub summary: String,
    pub details: String,
}

/// 释放动作级别
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseAction {
    /// 仅关闭停留在目标盘的文件管理器窗口（不杀桌面进程）
    CloseExplorerWindow,
    /// 已识别的编辑器仅请求关闭经确认的窗口。其他程序使用 Windows WM_CLOSE 或 Linux SIGTERM。
    GracefulClose,
    /// [Win 进阶] 仅断开指定只读句柄，不杀进程
    CloseHandleOnly,
    /// Win: TerminateProcess / Linux: SIGKILL
    ForceTerminate,
}

/// 弹出执行结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EjectOutcome {
    pub device_id: String,
    pub flushed: bool,
    pub unmounted: bool,
    pub media_ejected: bool,
    /// Windows 表示系统已确认安全移除，不能据此判断 USB 端口是否断电。
    pub powered_off: bool,
    pub message: String,
}

/// 安全删除结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteOutcome {
    pub path: PathBuf,
    pub moved_to_trash: bool,
    pub released_pids: Vec<u32>,
}

/// 统一错误类型（与 CLI 退出码严格对应）
#[derive(Debug, Error)]
pub enum UnholdError {
    #[error("设备或目标正在被占用: {message}")]
    Busy {
        message: String,
        scan: Option<Box<ScanResult>>,
    },

    #[error("检测到写入或在途 I/O（写速率 {write_bps} B/s，在途 I/O {in_flight_io}），已拦截操作")]
    ActiveWriteBlocked {
        write_bps: u64,
        in_flight_io: u64,
        scan: Option<Box<ScanResult>>,
    },

    #[error("权限不足: {0}")]
    PermissionDenied(String),

    #[error("目标不存在或已被拔出: {0}")]
    NotFound(String),

    #[error("当前平台或环境不支持该操作: {0}")]
    Unsupported(String),

    #[error("{message}")]
    Helper { code: i32, message: String },

    #[error("系统错误: {0}")]
    System(String),
}

impl UnholdError {
    /// 统一 CLI 退出码规范：
    /// 0 成功 | 1 一般错误 | 2 被占用 | 3 活跃写入高危拦截 | 4 权限不足 | 5 不存在
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Helper { code, .. } => *code,
            Self::Busy { .. } => 2,
            Self::ActiveWriteBlocked { .. } => 3,
            Self::PermissionDenied(_) => 4,
            Self::NotFound(_) => 5,
            Self::Unsupported(_) | Self::System(_) => 1,
        }
    }
}

/// 格式化字节容量（如 14.8 GB）
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

/// 格式化写入速率（如 18.4 MB/s）
pub fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}
