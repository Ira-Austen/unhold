# unhold（松手 / 解占）

极低占用、绿色免安装、跨平台的**外置存储安全弹出**与**文件占用解除**工具。

通过「写流量实时风控 + 分级温和释放 + 强制刷盘 + 硬件安全弹出/断电」，解决 U 盘/移动硬盘/光驱“正在使用无法弹出”和文件“被占用无法删除”的痛点，同时最大程度避免数据损坏。

## 特性

- **写入保护**：设备扫描合并卷级写速率、在途 I/O 与进程占用。采样失败时显示“未知”，JSON 的 `probe_error` 字段保留原因。检测到写入或无法确认设备写入状态时，停止自动释放和修复。
- **分级温和释放**：
  - Windows 只关闭目标路径范围内的资源管理器窗口。Linux 不自动退出文件管理器。
  - 其次发送优雅关闭信号（Windows `WM_CLOSE` / Linux `SIGTERM`）。
  - 温和关闭失败时保留占用。仅 Windows 支持手动断开已核实的只读句柄。删除前如释放失败、复查失败或仍有占用，会保留文件。
- **强制刷盘 + 硬件安全弹出/断电**：
  - Windows：`FlushFileBuffers` → `FSCTL_LOCK_VOLUME` → `FSCTL_DISMOUNT_VOLUME` → 光驱 `IOCTL_STORAGE_EJECT_MEDIA` / USB `CM_Request_Device_EjectW`。
  - Linux 通过 `syncfs` 刷盘，调用 UDisks2 卸载分区，并按设备能力弹仓或断电。实际权限取决于系统策略。卸载中断、弹仓或断电失败时会尝试重新挂载本次已卸载的分区。
- **Windows 防死锁扫描**会排除管道和字符设备，跳过已确认属于其他卷的句柄。单个磁盘句柄查询超时（50 ms）时保留已确认的占用，在 `probe_error` 中说明扫描不完整，并阻止依赖该结果的释放和删除。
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

## 扫描与释放

在「外置设备」或「文件解锁」的占用列表中，右键点击进程名，选择「打开文件所在位置」，即可在文件管理器中定位该进程的可执行文件。无法获取程序路径时，菜单项会置灰。部分 Linux 桌面只会打开所在目录。

`unhold-cli scan <目标>` 自动识别设备或路径。可用 `--device` 限定设备，用 `--path-only` 限定文件或目录，两者互斥。加上 `--elevate` 可请求管理员深度扫描。

手动释放须提供目标，例如 `unhold-cli release --pid 1234 --mode graceful --path "E:\Work\doc.txt"`。请先保存工作并替换示例 PID 和路径。程序会复查进程身份、占用和写入状态，确认失败时停止操作。

## 多架构构建与发布矩阵

Windows 请完整解压对应架构的 ZIP，保留同目录下的 `unhold.exe` 和 `unhold-cli.exe`，GUI 深度扫描会调用后者。

Windows 的弹出结果中，`powered_off: true` 表示系统已确认安全移除。USB 端口是否实际断电取决于硬件。

| 目标平台 | 架构 / 兼容说明 | CI/CD 自动化 |
| :--- | :--- | :--- |
| Windows 7 SP1 / 10 / 11 | `x86_64`（静态 CRT + `YY-Thunks`） | 自动测试并构建 `unhold-windows-x64.zip` |
| Windows 7 SP1 / 10 | `i686` 32 位（静态 CRT + `YY-Thunks`） | 自动构建 `unhold-windows-x86.zip` |
| 统信 UOS / 银河麒麟 / 主流 Linux | `x86_64`（`glibc 2.28` + `dlopen` fontconfig 零 C 链接依赖） | 自动测试并构建 `unhold-vX.Y-linux-x86_64.tar.gz` |
| 飞腾 / 鲲鹏（UOS / 银河麒麟） | `aarch64`（`glibc 2.28` + `dlopen` fontconfig） | 自动交叉构建 `unhold-vX.Y-linux-aarch64.tar.gz` |
| 龙芯新世界（3A6000 / openKylin / 新版 UOS 与麒麟） | `loongarch64`（ABI 2.0，纯 Rust 零外部 C 库链接） | 自动交叉构建 `unhold-vX.Y-linux-loongarch64.tar.gz` |
| 龙芯旧世界（存量 3A5000 / UOS V20 / 麒麟 V10 旧世界） | `loongarch64-oldworld`（ABI 1.0） | 提供专属 [Dockerfile.loongarch64-oldworld](packaging/linux/Dockerfile.loongarch64-oldworld) |

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPLv3)](LICENSE) 开源。
