# unhold（松手 / 解占）

极低占用、绿色免安装、跨平台的**外置存储安全弹出**与**文件占用解除**工具。

通过「写流量实时风控 + 分级温和释放 + 强制刷盘 + 硬件安全弹出/断电」，解决 U 盘/移动硬盘/光驱“正在使用无法弹出”和文件“被占用无法删除”的痛点，同时最大程度避免数据损坏。

## 特性

- **写流量实时风控**：弹出或释放前自动采样卷级/进程级写速率与在途 I/O，检测到活跃写入时自动标红拦截，严禁误强杀导致数据损坏。
- **分级温和释放**：
  - 优先关闭停留在目标盘的文件管理器窗口（Windows 通过 `IShellWindows` 精确关窗，不杀 `explorer.exe`）。
  - 其次发送优雅关闭信号（Windows `WM_CLOSE` / Linux `SIGTERM`）。
  - 可选单句柄关闭（Windows `DUPLICATE_CLOSE_SOURCE`）或最终二次确认强制结束。
- **强制刷盘 + 硬件安全弹出/断电**：
  - Windows：`FlushFileBuffers` → `FSCTL_LOCK_VOLUME` → `FSCTL_DISMOUNT_VOLUME` → 光驱 `IOCTL_STORAGE_EJECT_MEDIA` / USB `CM_Request_Device_EjectW`。
  - Linux：`syncfs` → UDisks2 `Filesystem.Unmount` → `Drive.Eject` / `Drive.PowerOff`（纯 Rust `zbus`，无需 root）。
- **防死锁扫描**：Windows 整盘扫描结合 Restart Manager 与 `NtQuerySystemInformation(64)`，动态探测 `File` 对象索引、过滤 `FILE_TYPE_DISK`，并由独立工作线程池施加 50ms 单句柄超时，彻底规避阻塞命名管道死锁。
- **极低占用绿色便携**：Slint 纯 CPU 软渲染（支持系统自带中文字体），零显卡驱动依赖；窗口隐藏即休眠回系统托盘，热插拔纯事件驱动零轮询。

## 工作区结构

- `crates/core` (`unhold-core`)：跨平台核心引擎（零 GUI 依赖）。
- `crates/cli` (`unhold-cli`)：命令行工具及按需提权执行通道（`--json`）。
- `crates/app` (`unhold`)：Slint 桌面主程序与系统托盘。
- `ui/`：Slint 声明式界面文件。
- `packaging/`：Windows 7/10/11 清单与构建脚本、Linux 绿色便携包及免 root 快捷方式脚本。

## 快速构建

```bash
# 仅检查/测试核心库（不触发 GUI 编译）
cargo test -p unhold-core

# 运行 CLI
cargo run -p unhold-cli -- devices
cargo run -p unhold-cli -- scan <路径或盘符>

# 运行桌面 GUI
cargo run -p unhold-app
```

## 多架构构建与发布矩阵

| 目标平台 | 架构 / 兼容说明 | CI/CD 自动化 |
| :--- | :--- | :--- |
| Windows 7 SP1 / 10 / 11 | `x86_64`（静态 CRT + `YY-Thunks`） | 自动测试并构建 `unhold-windows-x64.exe` |
| Windows 7 SP1 / 10 | `i686` 32 位（静态 CRT + `YY-Thunks`） | 自动构建 `unhold-windows-x86.exe` |
| 统信 UOS / 银河麒麟 / 主流 Linux | `x86_64`（`glibc 2.28` + `dlopen` fontconfig 零 C 链接依赖） | 自动测试并构建 `unhold-vX.Y-linux-x86_64.tar.gz` |
| 飞腾 / 鲲鹏（UOS / 银河麒麟） | `aarch64`（`glibc 2.28` + `dlopen` fontconfig） | 自动交叉构建 `unhold-vX.Y-linux-aarch64.tar.gz` |
| 龙芯新世界（3A6000 / openKylin / 新版 UOS 与麒麟） | `loongarch64`（ABI 2.0，纯 Rust 零外部 C 库链接） | 自动交叉构建 `unhold-vX.Y-linux-loongarch64.tar.gz` |
| 龙芯旧世界（存量 3A5000 / UOS V20 / 麒麟 V10 旧世界） | `loongarch64-oldworld`（ABI 1.0） | 提供专属 [Dockerfile.loongarch64-oldworld](packaging/linux/Dockerfile.loongarch64-oldworld) |

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPLv3)](LICENSE) 开源。
