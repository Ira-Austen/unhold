# `unhold` 完整开发文档

> **项目名称**：`unhold`（中文名：**松手** / **解占**）  
> **开源协议**：GNU General Public License v3.0 (GPLv3)  
> **核心定位**：极低占用、绿色免安装、跨平台的**外置存储安全弹出**与**文件占用解除**工具。通过「写流量实时风控 + 分级温和释放 + 强制刷盘 + 硬件安全弹出/断电」，彻底解决 U 盘/移动硬盘/光驱“正在使用无法弹出”和文件“被占用无法删除”的痛点，同时最大程度避免数据损坏。

---

## 1. 目标平台与约束矩阵

### 1.1 支持的操作系统与芯片架构

| 平台 | 支持版本 | 芯片架构 | 运行形态 | 权限要求 |
| :--- | :--- | :--- | :--- | :--- |
| **Windows** | Windows 7 SP1 / 10 / 11 | `x86_64`、`i686`（32 位 Win7/10 兼容） | 单文件绿色 `.exe` | 默认普通权限；查系统服务占用时按需 UAC 提权 |
| **国产 Linux** | 统信 UOS（V20/V23）、银河麒麟（V10/V11）、openKylin 及主流发行版 | `x86_64`、`aarch64`（飞腾/鲲鹏）、`loongarch64`（龙芯） | 免安装绿色目录 + `run.sh`（可选用户态快捷方式） | **默认免 root 完整可用**；仅极少数 root 服务占用时降级提示或可选 `pkexec` |

### 1.2 非功能性核心指标（性能与资源红线）

- **待机 CPU 占用**：托盘后台驻留时 **≈ 0%**（纯事件驱动，禁止后台定时轮询 `/proc` 或系统句柄）。
- **常驻内存占用**：隐藏窗口驻留托盘时控制在 **5–15 MB** 以内；弹出窗口渲染时 **< 40 MB**。
- **单次扫描延迟**：单文件扫描 **< 50 ms**；整盘（U 盘/移动硬盘）扫描 **< 300 ms**。
- **二进制体积极简**：Release 剥离符号后单二进制目标 **3–8 MB**，放 U 盘随身便携无压力。
- **信创零环境依赖**：Linux 端核心与 UI 避免依赖系统 `libdbus`、`libgtk`、`libappindicator` 及显卡 OpenGL/Vulkan 驱动。

---

## 2. 总体系统架构

### 2.1 分层与进程解耦设计

为同时满足 **低占用、免 root 运行、高安全性（不以管理员跑 GUI）**，项目采用三层模块 + 按需提权 Helper 架构：

```mermaid
flowchart TD
    subgraph UI["表现层：unhold-app (普通用户权限)"]
        Tray["系统托盘 (Win Shell_NotifyIcon / Linux ksni)"]
        SlintUI["Slint 界面 (纯 CPU software 软渲染)"]
        Hotplug["热插拔事件监听 (WM_DEVICECHANGE / UDisks2 D-Bus)"]
    end

    subgraph CLI["执行与提权层：unhold-cli (可独立使用 / 按需提权)"]
        Cmd["CLI 解析 & JSON-RPC 通道 (stdin/stdout)"]
        Elev["按需提权封装 (Win runas / Linux pkexec)"]
    end

    subgraph Core["核心引擎层：unhold-core (纯 Rust，零 GUI 依赖)"]
        Dev["设备管理 (DeviceProvider)"]
        Scan["占用扫描 (LockScanner)"]
        Probe["写流量探测 (IoActivityProbe)"]
        Rel["分级释放 (ProcessReleaser)"]
        Eject["刷盘与安全弹出 (VolumeEjector)"]
    end

    UI -->|"日常直接调用 / 同进程复用"| Core
    UI -.->|"仅遇权限不足时按需拉起"| CLI
    CLI --> Core
```

### 2.2 核心业务流程：安全弹出时序

任何针对 U 盘 / 移动硬盘 / 光驱的弹出操作，必须严格执行以下安全闭环，严禁跳过写入风控直接暴力强杀：

```mermaid
sequenceDiagram
    participant User as 用户
    participant App as unhold GUI/CLI
    participant Probe as 写流量探测 (IoProbe)
    participant Scan as 占用扫描 (Scanner)
    participant Rel as 分级释放 (Releaser)
    participant Eject as 刷盘弹出 (Ejector)

    User->>App: 点击「安全弹出」目标设备
    App->>Eject: 1. 快速尝试：Flush 刷盘 + 直接卸载
    alt 无任何占用
        Eject-->>App: 卸载并安全断电/弹仓成功
        App-->>User: 提示“现在可以安全拔出设备”
    else 提示 Busy (存在占用)
        App->>Probe: 2. 连续采样 500ms 检测写流量与在途 I/O
        App->>Scan: 3. 并发扫描目标卷所有占用进程与访问模式
        Probe-->>App: 返回实时写入速率 (write_bps) 与队列深度
        Scan-->>App: 返回 LockEntry 列表及风险等级 (红/黄/绿)
        alt 检测到活跃写入 (红色高危)
            App-->>User: 标红拦截警告（显示正在写入速率），禁止一键强杀
        else 仅只读 / 目录停留 / 静止句柄
            App-->>User: 展示占用进程列表与父进程树，提供分级释放选项
            User->>App: 确认释放（关闭窗口 → 优雅退出 → 强制结束）
            App->>Rel: 4. 执行对应级别的释放动作
            Rel-->>App: 释放完成
            App->>Eject: 5. 二次校验 → Flush 刷盘 → Lock/Unmount → 硬件弹出/断电
            Eject-->>App: 成功
            App-->>User: 提示“已安全释放并弹出设备”
        end
    end
```

---

## 3. Cargo Workspace 目录结构

```text
unhold/
├── .cargo/
│   └── config.toml                   # 开发期并发限制与高速低内存链接器配置 (lld / mold)
├── Cargo.toml                        # Workspace 配置与全局 Dev/Release 编译优化参数
├── LICENSE                           # GPLv3 开源协议
├── README.md
├── ui/                               # Slint 声明式界面文件
│   ├── app.slint                     # 主窗口框架（外置设备页 / 文件解锁页 / 设置页）
│   ├── components/
│   │   ├── device_card.slint         # 设备卡片（容量、总线、实时读写灯、一键弹出）
│   │   ├── lock_table.slint          # 占用进程树与风险色标（红/黄/绿）
│   │   └── danger_dialog.slint       # 写入中拦截警告 & 强杀二次确认框
│   └── theme.slint                   # 浅色/深色主题与中文字体回退规则
├── crates/
│   ├── core/                         # [库] 跨平台系统核心（零 GUI 依赖）
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── model.rs              # 核心数据结构与错误定义
│   │       ├── traits.rs             # 跨平台统一 Trait 接口
│   │       ├── risk.rs               # 风险评级引擎（结合句柄权限 + 写入流量 + 白名单）
│   │       ├── windows/
│   │       │   ├── mod.rs
│   │       │   ├── device.rs         # 逻辑盘符、USB/光驱识别、卷路径映射
│   │       │   ├── scanner.rs        # Restart Manager + NtQuerySystemInformation (防死锁)
│   │       │   ├── io_probe.rs       # IOCTL_DISK_PERFORMANCE + GetProcessIoCounters
│   │       │   ├── release.rs        # IShellWindows 关资源管理器窗 + WM_CLOSE + 关句柄 + 强杀
│   │       │   └── eject.rs          # FlushFileBuffers + LOCK/DISMOUNT + CM_Request_Device_EjectW
│   │       └── linux/
│   │           ├── mod.rs
│   │           ├── udisks.rs         # 基于 zbus 的 UDisks2 枚举、热插拔、卸载与断电
│   │           ├── proc_scan.rs      # 纯 Rust 解析 /proc/<pid>/{fd,fdinfo,cwd,maps}
│   │           ├── io_probe.rs       # 解析 /sys/block/<dev>/stat 写扇区增量与 in-flight
│   │           ├── release.rs        # SIGTERM 优雅退出 → SIGKILL
│   │           └── eject.rs          # syncfs + UDisks2 Unmount / Eject / PowerOff
│   ├── cli/                          # [可执行/模块] CLI 工具兼提权 Helper
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs               # 命令行参数解析与 --json 协议输出
│   │       └── elevate.rs            # 按需提权调用桥接（Win runas / Linux pkexec）
│   └── app/                          # [可执行] Slint 桌面主程序 + 系统托盘
│       ├── Cargo.toml
│       ├── build.rs                  # 编译 .slint + Windows 图标/DPI manifest/Win7 Thunk
│       └── src/
│           ├── main.rs               # 单实例锁、托盘常驻、按需唤起窗口
│           ├── tray.rs               # 跨平台托盘（Win 原生 / Linux ksni）
│           ├── hotplug.rs            # 设备热插拔后台监听线程
│           └── controller.rs         # UI 与 core 的异步任务桥接
├── packaging/
│   ├── windows/
│   │   ├── app.manifest              # Per-Monitor V2 DPI 感知 + asInvoker（免 UAC 启动）
│   │   └── build-win7.ps1            # 接入 YY-Thunks + VC-LTL 构建 Win7/10/11 通用 exe
│   └── linux/
│       ├── run.sh                    # 绿色免安装启动脚本（自动环境探测 + 字体/软渲染参数）
│       ├── install-user.sh           # 纯用户态写入 ~/.local/share/applications 快捷方式（免 root）
│       ├── uninstall-user.sh         # 清理用户态快捷方式与自启
│       └── build-portable.sh         # 打包绿色便携 tar.gz 的构建脚本
└── assets/
    ├── icon.svg
    └── icon.ico
```

---

## 4. 核心数据模型与 Trait 接口设计

`crates/core/src/model.rs` 定义全平台统一的数据结构，所有字段均实现 `serde::Serialize` / `Deserialize`，直接服务于 CLI `--json` 与提权 IPC：

```rust
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 可移动设备类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    UsbFlash,       // U 盘
    ExternalDisk,   // USB/Thunderbolt 移动硬盘
    OpticalDrive,   // 光驱 (CD/DVD/BD)
    CardReader,     // SD/TF 读卡器
    Unknown,
}

/// 可移动存储设备信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovableDevice {
    pub id: String,                     // Win: 卷 GUID/盘符; Linux: UDisks2 ObjectPath 或 /dev/sdX
    pub display_name: String,           // 卷标 + 型号，如 "KINGSTON (E:)"
    pub mount_points: Vec<PathBuf>,     // 挂载路径列表（Linux 多分区移动硬盘可能有多个挂载点）
    pub block_device: Option<String>,   // Linux: "sdb", Win: "\\\\.\\PhysicalDrive2"
    pub kind: DeviceKind,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub can_eject_media: bool,          // 是否支持物理弹仓（如光驱）
    pub can_power_off: bool,            // 是否支持安全下电（移动硬盘/U盘）
}

/// 句柄/进程对目标的访问方式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessMode {
    WorkingDir,     // 仅进程当前工作目录 (CWD) 停留在目标路径内
    ReadOnly,       // 只读打开句柄
    MemoryMapped,   // 内存映射 (mmap / DLL / exe 镜像)
    Write,          // 含写权限的句柄 (FILE_WRITE_DATA / O_WRONLY / O_RDWR)
    Unknown,
}

/// 综合风险等级（决定 UI 颜色与按钮策略）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe,           // 绿色：仅目录停留或只读句柄，且无写入流量
    Caution,        // 黄色：含写权限句柄或系统关键进程（如 explorer），但当前无写入流量
    ActiveWrite,    // 红色高危：检测到持续写入流量或在途 I/O，严禁一键强杀
}

/// 单条进程占用记录
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,                   // 进程名，如 "wps.exe" / "bash"
    pub exe_path: Option<PathBuf>,
    pub user: Option<String>,
    pub is_current_user: bool,
    pub is_system_critical: bool,       // 如 explorer.exe / csrss.exe / systemd 等，禁止直接强杀
    pub access_mode: AccessMode,
    pub risk: RiskLevel,
    pub write_bytes_per_sec: u64,       // 进程级实时写入速率
    pub locked_paths: Vec<PathBuf>,     // 命中的具体文件路径列表（最多截断展示前 N 条）
    pub raw_handles: Vec<u64>,          // Win 句柄值或 Linux fd 编号（供进阶单句柄操作）
}

/// 扫描结果汇总
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub target: String,
    pub entries: Vec<LockEntry>,
    pub device_write_bps: u64,          // 目标设备实时写入速率 (Bytes/s)
    pub in_flight_io: u64,              // 设备未完成在途 I/O 数量
    pub inaccessible_process_count: u32,// 因无管理员/root 权限跳过扫描的进程数
    pub scan_duration_ms: u64,
}

/// 释放动作级别
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseAction {
    CloseExplorerWindow, // 仅关闭停留在目标盘的文件管理器窗口（不杀桌面进程）
    GracefulClose,       // Win: WM_CLOSE / Linux: SIGTERM（等待程序自行落盘退出）
    CloseHandleOnly,     // [Win 进阶] 仅断开指定只读句柄，不杀进程
    ForceTerminate,      // Win: TerminateProcess / Linux: SIGKILL
}
```

### 跨平台 Trait 抽象（`crates/core/src/traits.rs`）

```rust
pub trait DeviceProvider: Send + Sync {
    fn list_removable_devices(&self) -> Result<Vec<RemovableDevice>, UnholdError>;
}

pub trait LockScanner: Send + Sync {
    /// 扫描单个文件、文件夹或整个挂载卷的占用情况
    fn scan(&self, target: &LockTarget) -> Result<ScanResult, UnholdError>;
}

pub trait IoActivityProbe: Send + Sync {
    /// 采样 duration_ms（默认 500ms）内设备的真实写入字节速率与队列深度
    fn probe_device_write(&self, device: &RemovableDevice, duration_ms: u64)
        -> Result<IoProbeSample, UnholdError>;
}

pub trait ProcessReleaser: Send + Sync {
    fn release(&self, entry: &LockEntry, action: ReleaseAction) -> Result<(), UnholdError>;
}

pub trait VolumeEjector: Send + Sync {
    /// 强制刷盘 → 锁卷/卸载 → 硬件弹出/安全断电
    fn flush_and_eject(&self, device: &RemovableDevice) -> Result<EjectOutcome, UnholdError>;
}
```

---

## 5. Windows 平台（Win7 / 10 / 11）实现规范

### 5.1 设备枚举与热插拔
- **识别逻辑**：
  1. 用 `GetLogicalDriveStringsW` 遍历盘符，再用 `GetDriveTypeW` 区分 `DRIVE_REMOVABLE`（U 盘/读卡器）、`DRIVE_CDROM`（光驱）和 `DRIVE_FIXED`。
  2. **关键细节**：很多 USB 移动硬盘在 Windows 中会被报告为 `DRIVE_FIXED`！必须对每个盘符打开卷句柄调用 `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)` 读取 `STORAGE_DEVICE_DESCRIPTOR.BusType`，当 `BusType == BusTypeUsb (7)` 或 `BusTypeSd` / `BusTypeSata`（热插拔 eSATA）时归入可移动外设列表。
- **零轮询热插拔**：创建一个不可见的 Message-Only 窗口（`HWND_MESSAGE`）监听 `WM_DEVICECHANGE` 消息（过滤 `DBT_DEVICEARRIVAL` 与 `DBT_DEVICEREMOVECOMPLETE`），仅在设备变动瞬间回调刷新列表。

### 5.2 双引擎占用扫描与“防管道死锁”铁律

| 扫描目标 | 首选引擎 | 原因 |
| :--- | :--- | :--- |
| 单个文件 / 少量文件 | **Restart Manager API** (`RmStartSession` / `RmRegisterResources` / `RmGetList`) | 免管理员权限、速度极快、零死锁风险 |
| 整个盘符（U 盘/移动硬盘）/ 文件夹 CWD | **`NtQuerySystemInformation(64)`** (`SystemExtendedHandleInformation`) | Restart Manager 不支持盘符根目录，且无法检测纯目录 `CWD` 占用 |

> [!CAUTION]
> **Windows 句柄查询经典死锁防范（必须严格遵守）**  
> 对处于阻塞读写的**命名管道（Named Pipe）**句柄调用 `NtQueryObject(ObjectNameInformation)` 或 `GetFinalPathNameByHandleW` 会导致线程**永久挂起（无法取消）**！
>
> **强制实现方案**：
> 1. 仅处理 `ObjectTypeIndex` 等于 `File` 类型的句柄（启动时用自身打开一个临时文件动态探测当前系统版本的 `File` 类型索引，**严禁硬编码索引号**，因为 Win7/Win10/Win11 索引值不同！）。
> 2. `DuplicateHandle` 复制句柄后，立即调用 `GetFileType(dup)`，**仅保留 `FILE_TYPE_DISK`**，直接丢弃 `FILE_TYPE_PIPE` 和 `FILE_TYPE_CHAR`。
> 3. 即使经过 `FILE_TYPE_DISK` 过滤，仍将路径解析放入**固定大小的 Worker 线程池**并设置单次 **50ms 超时**；超时句柄直接跳过并记录日志，确保主扫描永不卡死。

- **访问模式判定**：读取 `SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.GrantedAccess`：
  - 若包含 `FILE_WRITE_DATA (0x0002)`、`FILE_APPEND_DATA (0x0004)` 或 `GENERIC_WRITE (0x40000000)` → `AccessMode::Write`。
  - 结合 `NtQueryInformationProcess(ProcessBasicInformation)` 读取目标进程 PEB 中的 `CurrentDirectory` 判定 `AccessMode::WorkingDir`。
- **路径映射**：用 `QueryDosDeviceW` 建立 `\Device\HarddiskVolumeX` ↔ `E:` 的内存缓存映射表，将内核设备路径秒转为用户可读盘符路径。

### 5.3 写流量探测
- **卷级**：`DeviceIoControl(hVolume, IOCTL_DISK_PERFORMANCE, ...)` 读取 `DISK_PERFORMANCE` 结构体，间隔 500ms 采样两次，计算 `BytesWritten` 增量与 `QueueDepth`。
- **进程级**：`GetProcessIoCounters(hProcess)` 采样 `WriteTransferCount` 增量。

### 5.4 分级释放与资源管理器无痛处理
1. **资源管理器特殊处理（绝不杀 `explorer.exe`）**：通过 COM 接口 `IShellWindows` 遍历所有已打开的资源管理器窗口，获取 `IWebBrowserApp::get_LocationURL`，若路径位于目标盘符下，调用 `Quit()` 仅关闭该窗口/标签。
2. **温和关闭**：枚举该 PID 顶层窗口发送 `PostMessageW(hwnd, WM_CLOSE, 0, 0)`，轮询 1.5s 检查进程退出或句柄释放。
3. **进阶仅关句柄（可选）**：仅对 `AccessMode::ReadOnly` 或用户显式勾选的句柄，通过 `DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)` 断开单个句柄。
4. **强制终止**：确认 `RiskLevel != ActiveWrite`（或用户强制二次确认）后执行 `TerminateProcess`。

### 5.5 强制刷盘与安全弹出
按严格顺序执行：
1. 打开卷 `\\.\E:`（`GENERIC_READ | GENERIC_WRITE`），调用 **`FlushFileBuffers(hVolume)`** 刷空内核脏缓存。
2. `DeviceIoControl` 执行 **`FSCTL_LOCK_VOLUME`**（成功即证明 100% 无残留占用）→ **`FSCTL_DISMOUNT_VOLUME`**。
3. 硬件弹出：
   - **光驱**：调用 **`IOCTL_STORAGE_EJECT_MEDIA`** 弹出光盘托盘。
   - **U 盘 / 移动硬盘**：通过 `IOCTL_STORAGE_GET_DEVICE_NUMBER` + `SetupDi*` 找到对应的 `DEVINST` 节点，向上定位至可移除父设备节点，调用 **`CM_Request_Device_EjectW`**（与 Windows 原生“安全删除硬件”完全等价，触发硬盘磁头归位与 USB 端口下电）。

### 5.6 Windows 7（含 32 位 `i686`）专项兼容规范
- **编译链处理**：Rust 1.78+ 标准库默认引入了 Win8/Win10 API（如 `ProcessPrng`、`WaitOnAddress`）。发布构建需按架构分别接入 **`YY-Thunks`**（`x64` 与 `x86` 对应 `.obj`）或使用 Win7 兼容 target（`x86_64-win7-windows-msvc` / `i686-win7-windows-msvc`），将高版本 API 自动降级桥接到 Win7 系统库。
- **32 位 / 64 位架构对应原则（WoW64 注意事项）**：32 位进程在 64 位 Windows（WoW64）下读取 64 位目标进程的 PEB（如 `CurrentDirectory`）会受限，且 `SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX` 结构体指针宽度随架构变化（须使用 `usize` / `HANDLE` 而非写死 `u64`）。因此：**32 位系统运行 `x86` 版，64 位系统运行 `x64` 版**；代码层面对所有指针/句柄偏移严格采用原生字长（`usize`），并在 `x86` 版检测到运行于 WoW64（`IsWow64Process`）时给出提示建议换用 `x64` 版。
- **清单文件**：嵌入 `app.manifest`，声明 `asInvoker`（双击免 UAC 弹窗）及 Windows 7/8/10/11 兼容性 GUID。
- **渲染保障**：默认走 Slint `software` 软渲染，避免 Win7 缺失 DirectX 12 / Vulkan / 老旧 Intel 集显 OpenGL 驱动导致白屏。

---

## 6. Linux 平台（UOS / 银河麒麟）实现规范

### 6.1 无 `root` 权限策略与能力边界
- **普通桌面用户免 root 全链路**：
  - 设备枚举、热插拔监听、磁盘写流量读取（`/sys/block/*/stat`）、当前用户所有进程句柄扫描（`/proc/<pid>/fd*`）、优雅/强制关闭自己进程、`syncfs` 刷盘、`UDisks2` 安全卸载/光驱弹仓/移动硬盘断电——**全部无需 root 密码即可直接完成**。
- **遇系统级（root）占用时的降级体验**：
  - 扫描 `/proc` 时记录返回 `EACCES` 的进程数 `inaccessible_process_count`。
  - 当 `UDisks2 Unmount` 报错 `org.freedesktop.UDisks2.Error.DeviceBusy`，但当前用户占用列表为空时：
    - 提示用户：“当前登录用户下无占用程序，可能是系统后台服务（如杀毒软件、安全审计或系统索引）正在读取该设备，请等待数秒后重试。”
    - 仅当检测到系统存在可用 `pkexec` 且用户点击「管理员深度扫描」时，才尝试提权调用 `unhold-cli scan --json`。

### 6.2 设备枚举与热插拔（纯 Rust `zbus`）
使用纯 Rust 实现的 **`zbus`**（零 `libdbus` 依赖）连接系统总线 `org.freedesktop.UDisks2`：
- 调用 `ObjectManager.GetManagedObjects` 一次性拉取所有 `Drive`、`Block`、`Filesystem` 对象。
- 筛选外置设备：`Drive.Removable == true || Drive.ConnectionBus == "usb" || Drive.Optical == true`。
- 精准识别多分区移动硬盘：同一个 `Drive` 对象路径下可能挂着 `/dev/sdb1`、`/dev/sdb2` 两个 `Filesystem`，聚合展示为一个设备卡片，弹出时自动依次卸载所有分区后再对 `Drive` 执行 `PowerOff`。
- **零轮询热插拔**：订阅 `ObjectManager` 的 `InterfacesAdded` / `InterfacesRemoved` D-Bus 信号。

### 6.3 占用扫描（零依赖 `/proc` 解析器）
遍历 `/proc` 下所有纯数字 PID 目录（仅需几十毫秒）：
1. **权限快筛**：先查目录 `uid`，非本用户且无权读 `fd` 则 `inaccessible_process_count += 1` 后跳过。
2. **工作目录占用**：`fs::read_link("/proc/<pid>/cwd")`，若以目标挂载点/目录为前缀 → 记为 `AccessMode::WorkingDir`（绿色低风险）。
3. **打开文件句柄与读写权限**：
   - 遍历 `/proc/<pid>/fd/*`，`read_link` 检查是否命中目标路径。
   - 命中后读取 `/proc/<pid>/fdinfo/<fd>`，解析 `flags:` 后的八进制数：
     - `flags & 0o3 == 0o0` (`O_RDONLY`) → `AccessMode::ReadOnly`
     - `flags & 0o3 != 0o0` (`O_WRONLY` / `O_RDWR`) → `AccessMode::Write`
4. **内存映射文件**：解析 `/proc/<pid>/maps`，若映射路径命中目标且权限段含 `w` → `Write`，否则 → `MemoryMapped`。
5. **进程元数据**：从 `/proc/<pid>/stat` 提取 `ppid`（构建父进程树），从 `/proc/<pid>/comm` 和 `cmdline` 提取进程名与启动命令。

### 6.4 写流量检测（`/sys/block`）
读取 `/sys/block/<dev_name>/stat`（空格分隔的 11+ 个字段）：
- 字段 7（0-indexed 为 `6`）：`sectors_written`（每扇区 512 字节）。间隔 500ms 采样两次计算实时写入字节速率 `device_write_bps`。
- 字段 9（0-indexed 为 `8`）：`in_flight`（当前硬件队列中正在进行的 I/O 数）。只要 `device_write_bps > 0 || in_flight > 0`，即判定存在活跃磁盘活动。

### 6.5 刷盘、安全卸载、弹仓与硬盘断电
1. **精准刷盘**：对每个待卸载挂载点以 `O_RDONLY | O_DIRECTORY` 打开 fd，调用 **`libc::syncfs(fd)`**（仅刷目标分区脏页，不会像全局 `sync()` 那样卡住整个系统）。
2. **D-Bus 安全卸载**：对同一物理盘下所有已挂载 `Filesystem` 依次调用 `UDisks2.Filesystem.Unmount(options)`。
3. **硬件弹出 / 断电**：
   - 若 `Drive.Optical == true` 且 `Ejectable == true` → 调用 `UDisks2.Drive.Eject`（触发物理光驱弹仓；兜底可用 `ioctl(fd, CDROMEJECT)`）。
   - 若 `Drive.CanPowerOff == true` → 调用 `UDisks2.Drive.PowerOff`（让 USB 移动硬盘磁头归位、电机停转、USB 端口下电）。

### 6.6 国产桌面与多架构适配细节
- **托盘协议**：使用纯 Rust 的 **`ksni`**（D-Bus `org.kde.StatusNotifierWatcher` 协议），实测兼容 UOS（DDE 桌面）与银河麒麟（UKUI 桌面），彻底告别 `libappindicator` 缺失报错。
- **中文字体策略**：不内嵌字体文件以保持二进制极简体积；直接复用 UOS / 银河麒麟系统自带中文字体（Slint / Fontconfig 自动回退至 `Noto Sans CJK SC`、`Source Han Sans CN`、`WenQuanYi Micro Hei` 等系统字体）。
- **龙芯双世界（ABI 1.0 / ABI 2.0）**：
  - 新世界（3A6000 / openKylin / 新版 UOS 与麒麟）：直接使用 Rust 官方 Tier 2 target `loongarch64-unknown-linux-gnu`。
  - 旧世界（存量 3A5000 / UOS V20 / 银河麒麟 V10 旧世界）：保持 `unhold-core` 零外部 C 库依赖，在龙芯旧世界专属构建容器中编译并单独发布 `loongarch64-oldworld` 绿色包。

---

## 7. CLI 命令规范与 JSON 协议

`unhold-cli` 既是独立的开发者命令行工具，也是 GUI 按需提权时的执行后端：

| 命令 | 说明 |
| :--- | :--- |
| `unhold devices [--json]` | 列出当前所有可移动外设（U 盘、移动硬盘、光驱）及挂载状态 |
| `unhold scan <path_or_drive> [--json]` | 扫描文件、文件夹或整盘占用进程，附带父进程树与读写风险评级 |
| `unhold probe <drive> [--ms 500] [--json]` | 检测指定磁盘当前实时写入速率与在途 I/O |
| `unhold release --pid <PID> --mode <window\|graceful\|handle\|kill>` | 按指定温和级别释放占用 |
| `unhold eject <drive> [--release-safe] [--force]` | 执行刷盘并安全弹出设备；`--release-safe` 自动温和释放绿色低风险占用 |
| `unhold delete <path> [--trash] [--release-safe]` | 检测并释放文件占用后安全删除（`--trash` 移入回收站） |

### 统一退出码规范
- `0`：操作完全成功
- `1`：一般性系统错误
- `2`：存在占用进程导致无法操作（需用户处理）
- `3`：检测到**活跃写入流量（高危拦截）**，已中止释放/弹出
- `4`：权限不足（存在无法读取/操作的系统级进程）
- `5`：目标设备或文件不存在 / 已被拔出

---

## 8. GUI 界面与低占用优化设计

### 8.1 界面信息架构（极简双视图）
- **常驻托盘菜单**：
  - 顶部直接列出当前已插入的外置设备（点击即可直接发起「检测并安全弹出」）。
  - 「打开主窗口」、「拖放文件查占用」、「退出」。
- **主窗口（推荐 680 × 460 px 紧凑卡片风）**：
  1. **「外置设备」页**：设备卡片列表（图标区分 U 盘/移动硬盘/光驱、容量条、读写状态指示灯、「查看占用」「安全弹出」双按钮）。弹出遇阻时原地展开占用进程树。
  2. **「文件解锁」页**：支持将任意删不掉的文件/文件夹**直接拖入窗口**，立即展示占用进程、读写风险标签（🟢 仅目录/只读、🟡 写句柄静止、🔴 正在写入）、一键「关闭占用并删除」。

### 8.2 极致低占用工程手段
1. **隐藏即休眠**：点击关闭按钮仅隐藏窗口回托盘，停止所有定时采样器与 Slint 动画帧，CPU 归零。
2. **Release 体积与内存优化**（根 `Cargo.toml`）：
   ```toml
   [profile.release]
   opt-level = "z"       # 优先优化二进制体积（适合随身绿色版）
   lto = "thin"
   codegen-units = 1
   strip = true
   panic = "abort"
   ```
3. **单实例运行**：启动时通过命名互斥体（Windows `CreateMutexW`）或用户态 Unix Socket（Linux `$XDG_RUNTIME_DIR/unhold.sock`）防多开；二次启动直接唤起已有托盘实例窗口。

---

## 9. 核心依赖与绿色便携打包方案

### 9.1 精简依赖清单（坚持最小 C 依赖原则）

| 层级 | Crate | 选型理由 |
| :--- | :--- | :--- |
| **通用** | `serde`, `serde_json`, `thiserror`, `clap`, `tracing` | 标准生态，纯 Rust，交叉编译零阻力 |
| **GUI** | `slint` (`backend-winit`, `renderer-software`) | GPLv3 开源免费；纯 CPU 软渲染通吃 Win7 与国产信创老显卡 |
| **Windows** | `windows` (精简 Win32/SetupDi/RestartManager/COM features) | 微软官方绑定，直接覆盖 Win7–Win11 |
| **Linux D-Bus** | `zbus` (blocking 模式，减少异步运行时体积) | **纯 Rust**，零 `libdbus` C 依赖，ARM64/龙芯编译极顺畅 |
| **Linux 托盘** | `ksni` | **纯 Rust** StatusNotifierItem，兼容 UOS DDE 与银河麒麟 UKUI |
| **Linux 系统调用** | `libc` | 调 `syncfs`、`kill`、`ioctl(CDROMEJECT)` |

### 9.2 Linux 绿色免安装启动脚本（`packaging/linux/run.sh` 规范）
```bash
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 强制开启 Slint 纯软件渲染（规避信创机/老集显 OpenGL 驱动崩溃或黑屏）
export SLINT_BACKEND="winit-software"

# 避免部分精简桌面环境变量缺失
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

exec "$APP_DIR/bin/unhold" "$@"
```

### 9.3 多平台构建矩阵

| 发布包名 | 目标环境 | 构建环境要求 |
| :--- | :--- | :--- |
| `unhold-vX.Y-windows-x64.exe` | Win7 SP1 / Win10 / Win11 (64 位) | Windows MSVC (`x86_64`) + `YY-Thunks` + `VC-LTL` |
| `unhold-vX.Y-windows-x86.exe` | Win7 SP1 / Win10 (32 位) | Windows MSVC (`i686`) + `YY-Thunks (x86)` + `VC-LTL` |
| `unhold-vX.Y-linux-x86_64.tar.gz` | UOS / 银河麒麟 / 主流 Linux (x64) | Debian 10 (glibc 2.28) 容器编译 |
| `unhold-vX.Y-linux-aarch64.tar.gz` | 飞腾 / 鲲鹏 (UOS / 银河麒麟) | Debian 10 ARM64 (glibc 2.28) 容器编译 |
| `unhold-vX.Y-linux-loongarch64.tar.gz` | 龙芯新世界 (3A6000 / 新版系统) | `loongarch64-unknown-linux-gnu` 工具链 |
| `unhold-vX.Y-linux-loongarch64-oldworld.tar.gz` | 龙芯旧世界 (存量 3A5000 / UOS V20 / 麒麟 V10) | 龙芯旧世界专属构建镜像 |

### 9.4 开发期 Rust 编译减负与低占用配置

为避免开发阶段 `target/` 膨胀至数 GB、链接阶段内存飙升及 IDE 卡顿，建议在仓库中直接落地以下配置：

1. **根 `Cargo.toml` 精简开发期调试符号**（可节省 60%–80% 硬盘占用与链接内存）：
   ```toml
   [profile.dev]
   # 仅保留 panic 行号堆栈；若不需要行号可直接设为 0
   debug = "line-tables-only"
   incremental = true

   # 第三方依赖（slint / windows / zbus 等）彻底关闭调试符号，只优化编一次
   [profile.dev.package."*"]
   debug = 0
   opt-level = 2
   ```
   *(注意：`lto = "thin"` 与 `codegen-units = 1` 仅配置在 `[profile.release]`，切勿放入 `dev`。)*

2. **`.cargo/config.toml` 限制并发数并替换高速低内存链接器**：
   ```toml
   [build]
   # 按本机内存设置上限（如 16GB 内存建议设为 4~6），避免多 rustc 并发吃光内存
   jobs = 4

   # Windows：优先使用 lld 链接器（比默认 MSVC link.exe 更快、峰值内存更低）
   [target.x86_64-pc-windows-msvc]
   linker = "rust-lld"

   # Linux 本机开发：推荐安装 mold（sudo apt install mold）或 lld
   [target.x86_64-unknown-linux-gnu]
   linker = "clang"
   rustflags = ["-C", "link-arg=-fuse-ld=mold"]
   ```

3. **降低 `rust-analyzer`（VS Code / IDE）资源占用**：
   - 保持 `"rust-analyzer.cargo.targetDir": false`（避免额外生成双份 `target/` 导致硬盘占用翻倍）。
   - 将 `"rust-analyzer.check.command"` 设为 `"check"` 而非 `"clippy"`；低配开发机可关闭 `"rust-analyzer.checkOnSave"` 改为按需手动执行 `cargo check`。

4. **基于 Workspace 的低开销日常开发流**：
   - **底层与 UI 解耦迭代**：开发扫描/刷盘/弹出逻辑时只运行 `cargo check -p unhold-core` 或 `cargo test -p unhold-core`（完全不触发 Slint 编译）；调整 `.slint` 样式时使用 **Slint VS Code 插件的 Live Preview** 实现零 Rust 编译实时预览。
   - **精准裁剪依赖特性**：`windows` crate 严格只开启实际用到的 Win32 feature，防止冗余模块撑大编译体积。
   - **增量清理与缓存复用**：日常使用 `cargo-sweep`（如 `cargo sweep --time 7`）替代 `cargo clean` 清理过期构建产物；多分支/多项目开发可配置 `sccache` 复用第三方依赖编译缓存。

---

## 10. 测试矩阵与分阶段开发路线图

### 10.1 关键测试用例（防回归必测）
1. **死锁压测（Windows）**：后台刻意启动挂起读写的命名管道服务，执行全盘 `unhold scan`，验证扫描在 300ms 内正常返回且无线程泄漏。
2. **活跃写入拦截测试**：向 U 盘持续拷贝 2GB 大文件（或 `dd` 持续写入），触发 `unhold eject`，验证必须触发 **红色高危拦截** 并准确显示写入速率。
3. **只读 / CWD 温和释放测试**：
   - 终端 `cd` 进入 U 盘目录 → 识别为绿色 `WorkingDir`。
   - Windows 资源管理器打开 U 盘目录 → 验证仅关闭该窗口且 **桌面任务栏（`explorer.exe`）不重启**。
4. **硬件断电与光驱弹仓测试**：实测 USB 移动硬盘弹出后指示灯熄灭/停转；光驱（或虚拟光驱）正常弹仓。
5. **无 root 信创验收**：在**未开开发者模式、无 root 密码**的 UOS 与银河麒麟虚拟机/真机中解压 `.tar.gz`，运行 `run.sh` 跑通全流程。

### 10.2 分阶段里程碑（Roadmap）

- **Milestone 1（第 1–2 周）：核心引擎 + CLI 原型**
  - 初始化 Cargo Workspace，完成 `unhold-core` 与 `unhold-cli`。
  - 实现 Windows 端设备枚举、Restart Manager + `NtQuerySystemInformation`（含防死锁超时）、写流量探测、`FlushFileBuffers` + `CM_Request_Device_EjectW`。
  - 实现 Linux 端 `zbus` UDisks2、`/proc` 解析、`/sys/block` 写流量探测、`syncfs` + 安全卸载断电。
- **Milestone 2（第 3 周）：风险评级与分级释放完善**
  - 完成资源管理器无痛关窗（Windows `IShellWindows`）、父进程树展示、单句柄关闭、文件占用后删除/移入回收站。
  - 完成按需提权桥接（UAC / `pkexec`）与无 root 优雅降级提示。
- **Milestone 3（第 4 周）：Slint 低占用 GUI 与系统托盘**
  - 实现主窗口（设备卡片 + 拖拽查文件占用 + 风险警告框）、系统托盘（Win + Linux `ksni`）、热插拔 0 轮询监听、单实例锁与待机内存调优。
- **Milestone 4（第 5 周）：全平台兼容打磨与开源发布**
  - 打通 Win7（`YY-Thunks`）、低版本 glibc 容器（x86_64/ARM64）与龙芯（新/旧世界）构建脚本。
  - 在 Win7、Win11、UOS、银河麒麟真机/虚拟机完成验收测试并发布 `v0.1.0`。
