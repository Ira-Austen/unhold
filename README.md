# unhold（松手 / 解占）

极低占用、绿色免安装、跨平台的**外置存储安全弹出**与**文件占用解除**工具。

通过「写流量实时风控 + 分级温和释放 + 强制刷盘 + 硬件安全弹出/断电」，解决 U 盘 / 移动硬盘 / 光驱“正在使用无法弹出”和文件“被占用无法删除”的痛点，同时最大程度避免数据损坏。

## 特性

- **写入保护与可取消等待落盘**：
  - 设备扫描合并卷级写速率、在途 I/O 与进程占用；采样失败时显示“未知”，JSON 的 `probe_error` 字段保留原因。检测到写入或无法确认设备写入状态时，停止自动释放和修复。
  - 检测到写入时支持「等待写入完成后自动弹出」。设备卡片显示等待耗时、写入速率与刷盘阶段。等待期间可点击「取消等待」，进入最终弹出阶段后无法取消。
- **深度占用分析与诊断**：
  - **占用文件详情展开**：Windows 与 Linux 核心层每进程最多记录 16 条占用路径（超上限自动提示）；界面可点击路径栏展开全部路径，支持逐条复制或定位所在目录。
  - **扩展进程右键菜单**：支持打开程序所在位置、复制 PID、复制程序路径、复制占用路径（含多路径批量复制）、打开占用文件所在目录，Windows 下额外支持查看程序属性。
  - **持久弹出失败诊断**：弹出失败时明确区分程序占用、高权限进程未访问、写入状态未知、活跃写入、权限不足与系统拒绝等情况，自动展开相关占用进程并提供建议操作、复制诊断信息与一键重试。
  - **Windows 防死锁扫描**：排除管道和字符设备，跳过已确认属于其他卷的句柄；单个磁盘句柄查询超时（50 ms）时保留已确认占用并在 `probe_error` 中说明扫描不完整，阻止依据不完整结果的释放和删除。
- **分级温和释放**：
  - Windows 只关闭目标路径范围内的资源管理器窗口；Linux 不自动退出文件管理器。
  - 其次发送优雅关闭信号（Windows `WM_CLOSE` / Linux `SIGTERM`）。
  - 温和关闭失败时保留占用；仅 Windows 支持手动断开已核实的只读句柄。删除前如释放失败、复查失败或仍有占用，会保留文件。
- **强制刷盘 + 硬件安全弹出/断电**：
  - Windows：`FlushFileBuffers` → `FSCTL_LOCK_VOLUME` → `FSCTL_DISMOUNT_VOLUME` → 光驱 `IOCTL_STORAGE_EJECT_MEDIA` / USB `CM_Request_Device_EjectW`。
  - Linux：通过 `syncfs` 刷盘，调用 UDisks2 卸载分区，并按设备能力弹仓或断电（实际权限取决于系统策略）；卸载中断、弹仓或断电失败时会尝试重新挂载本次已卸载的分区。
  - **批量安全弹出**按物理设备统计成功、失败和跳过的数量。Windows 弹出多分区磁盘时会复查同盘各卷，任一卷正在写入或状态未知时停止该盘的弹出。已在执行其他任务的设备会列为跳过。
  - **设备详情**显示文件系统、型号、容量、介质状态与硬件能力，区分只读光盘、空光驱与未挂载设备。
- **日常效率与绿色便携**：
  - **多文件拖入合并扫描**支持同时拖入多个文件或文件夹。按回车或点击「扫描」可重新检查原有目标。任一目标缺失时会提示路径并停止本次扫描。要删除文件，请先切换到单路径模式。
  - **Windows 资源管理器右键集成（可选）**：默认关闭，可在设置页一键注册或移除 `HKCU` 当前用户右键菜单「使用 unhold 查看占用」（免管理员、便携移动后自动检测过期路径；Win11 位于「显示更多选项」），并支持单实例唤醒直接传参扫描。
  - **低占用刷新**使用 Slint CPU 软渲染。前台根据写入、占用和空闲状态将刷新间隔调整为 1 至 5 秒，隐藏回托盘后暂停定时扫描，热插拔由系统事件触发。多设备共享采样窗口，按各自的实际采样时长计算写入速率。
  - **运行诊断**使用内存记录，默认不写磁盘。复制的诊断报告保留错误类别和统计信息，省略原始错误文本、文件路径、程序名和卷标。弹出失败报告还包含相关进程的 PID。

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

- **桌面端交互**：
  - 在「外置设备」或「文件解锁」的占用列表中，点击进程下方路径栏可展开全部已记录占用路径并逐条复制或打开所在目录；右键进程行可打开程序位置、复制 PID / 程序路径 / 占用路径、定位占用文件或查看程序属性（Windows）。
  - 支持直接通过命令行唤起桌面端扫描指定路径：`unhold --scan "E:\Work\doc.txt"`（若已有实例驻留托盘，会自动唤醒并切换至「文件解锁」执行扫描）。
- **命令行 (`unhold-cli`)**：
  - `unhold-cli scan <目标...>` 自动识别设备或路径，支持传入多个路径合并扫描；可用 `--device` 限定单个设备，用 `--path-only` 限定文件或目录（两者互斥）；加上 `--elevate` 可请求管理员深度扫描。
  - 手动释放须提供目标，例如 `unhold-cli release --pid 1234 --mode graceful --path "E:\Work\doc.txt"`。请先保存工作并替换示例 PID 和路径，程序会复查进程身份、占用和写入状态，确认失败时停止操作。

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
