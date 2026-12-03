mod elevate;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use unhold_core::model::{
    format_bytes, format_rate, LockTarget, ReleaseAction, RiskLevel, ScanResult, UnholdError,
};
use unhold_core::risk::build_process_tree;
use unhold_core::traits::{DeviceProvider, IoActivityProbe, LockScanner};
use unhold_core::{
    is_wow64_environment, release_pid, resolve_device, safe_delete_path, safe_eject_device,
    PlatformEngine, SafeEjectOptions,
};

#[derive(Parser, Debug)]
#[command(
    name = "unhold",
    version,
    about = "unhold（松手 / 解占）：外置存储安全弹出与文件占用解除命令行工具"
)]
struct Cli {
    /// 以 JSON 格式输出结构化结果（便于脚本或 GUI 提权桥接）
    #[arg(long, global = true)]
    json: bool,

    /// 将输出结果写入指定文件（供 Windows UAC 提权通道回传数据）
    #[arg(long, global = true, hide = true)]
    output_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 列出当前所有可移动外设（U 盘、移动硬盘、光驱）及挂载状态
    Devices,

    /// 扫描文件、文件夹或整盘占用进程，附带父进程树与读写风险评级
    Scan {
        /// 文件路径、文件夹路径或盘符（如 E: / /media/user/USB）
        target: String,
        /// 权限不足时通过 UAC / pkexec 发起管理员深度扫描
        #[arg(long)]
        elevate: bool,
    },

    /// 检测指定磁盘当前实时写入速率与在途 I/O
    Probe {
        /// 盘符或设备路径（如 E: / sdb）
        drive: String,
        /// 采样时间（毫秒）
        #[arg(long, default_value_t = 500)]
        ms: u64,
    },

    /// 按指定温和级别释放占用进程
    Release {
        #[arg(long)]
        pid: u32,
        #[arg(long, value_enum)]
        mode: ReleaseModeArg,
        /// 仅 mode=handle 时使用，逗号分隔的句柄值（支持 0x 十六进制或十进制）
        #[arg(long)]
        handles: Option<String>,
        /// 仅 mode=window 时使用，目标盘符或路径
        #[arg(long)]
        path: Option<PathBuf>,
        /// 可选进程名（用于关键进程保护校验）
        #[arg(long)]
        name: Option<String>,
    },

    /// 执行刷盘并安全弹出设备
    Eject {
        /// 盘符或设备路径
        drive: String,
        /// 自动温和释放绿色低风险占用与文件管理器窗口
        #[arg(long)]
        release_safe: bool,
        /// 允许释放静止的黄色谨慎占用（仍严格拦截红色活跃写入）
        #[arg(long)]
        force: bool,
        /// 写流量采样时间（毫秒）
        #[arg(long, default_value_t = 500)]
        ms: u64,
    },

    /// 检测并释放文件占用后安全删除
    Delete {
        path: PathBuf,
        /// 移入系统回收站而非永久删除
        #[arg(long)]
        trash: bool,
        /// 自动温和释放绿色低风险占用
        #[arg(long)]
        release_safe: bool,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ReleaseModeArg {
    Window,
    Graceful,
    Handle,
    Kill,
}

impl From<ReleaseModeArg> for ReleaseAction {
    fn from(value: ReleaseModeArg) -> Self {
        match value {
            ReleaseModeArg::Window => ReleaseAction::CloseExplorerWindow,
            ReleaseModeArg::Graceful => ReleaseAction::GracefulClose,
            ReleaseModeArg::Handle => ReleaseAction::CloseHandleOnly,
            ReleaseModeArg::Kill => ReleaseAction::ForceTerminate,
        }
    }
}

#[derive(Serialize)]
struct JsonErrorEnvelope {
    ok: bool,
    exit_code: i32,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan: Option<ScanResult>,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let json_mode = cli.json;
    let output_file = cli.output_file.clone();

    if !json_mode && is_wow64_environment() {
        eprintln!(
            "[提示] 当前为 32 位 (x86) 版本运行在 64 位 Windows 下，读取 64 位进程工作目录可能受限，建议换用 x64 版本。"
        );
    }

    match run(cli) {
        Ok(rendered) => {
            emit_output(&rendered, output_file.as_ref());
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = err.exit_code();
            if json_mode {
                let scan = match &err {
                    UnholdError::Busy { scan, .. } | UnholdError::ActiveWriteBlocked { scan, .. } => {
                        scan.as_deref().cloned()
                    }
                    _ => None,
                };
                let envelope = JsonErrorEnvelope {
                    ok: false,
                    exit_code: code,
                    error: err.to_string(),
                    scan,
                };
                let payload = serde_json::to_string_pretty(&envelope)
                    .unwrap_or_else(|_| format!("{{\"ok\":false,\"error\":\"{err}\"}}"));
                emit_output(&payload, output_file.as_ref());
            } else {
                eprintln!("错误: {err}");
                if let UnholdError::Busy { scan: Some(s), .. }
                | UnholdError::ActiveWriteBlocked { scan: Some(s), .. } = &err
                {
                    eprintln!("\n{}", format_scan_human(s));
                }
            }
            ExitCode::from(code as u8)
        }
    }
}

fn emit_output(text: &str, output_file: Option<&PathBuf>) {
    if let Some(path) = output_file {
        let _ = std::fs::write(path, text);
    } else {
        println!("{text}");
    }
}

fn run(cli: Cli) -> Result<String, UnholdError> {
    let engine = PlatformEngine::new();
    let json = cli.json;

    match cli.command {
        Commands::Devices => {
            let devices = engine.list_removable_devices()?;
            if json {
                return to_json(&devices);
            }
            if devices.is_empty() {
                return Ok("未检测到可移动存储设备。".into());
            }
            let mut lines = Vec::new();
            for d in &devices {
                let mounts = d
                    .mount_points
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let space = if d.total_bytes > 0 {
                    format!(
                        "{} / {}",
                        format_bytes(d.used_bytes()),
                        format_bytes(d.total_bytes)
                    )
                } else {
                    "未知容量".into()
                };
                lines.push(format!(
                    "[{}] {} | {} | 挂载: {} | 容量: {}",
                    d.id,
                    d.display_name,
                    d.kind.label_zh(),
                    if mounts.is_empty() { "未挂载" } else { &mounts },
                    space
                ));
            }
            Ok(lines.join("\n"))
        }

        Commands::Scan { target, elevate } => {
            if elevate {
                let raw_json = elevate::run_elevated_cli(&["scan".into(), target])?;
                if json {
                    return Ok(raw_json);
                }
                let parsed: ScanResult = serde_json::from_str(&raw_json)
                    .map_err(|e| UnholdError::System(format!("解析提权扫描结果失败: {e}")))?;
                return Ok(format_scan_human(&parsed));
            }

            let lock_target = if let Ok(dev) = resolve_device(&engine, &target) {
                LockTarget::Device(dev)
            } else {
                LockTarget::from_path(&target)
            };

            let result = engine.scan(&lock_target)?;
            if json {
                to_json(&result)
            } else {
                Ok(format_scan_human(&result))
            }
        }

        Commands::Probe { drive, ms } => {
            let device = resolve_device(&engine, &drive)?;
            let sample = engine.probe_device_write(&device, ms)?;
            if json {
                to_json(&sample)
            } else {
                let status = if sample.is_active() {
                    "活跃写入中 (高危)"
                } else {
                    "空闲"
                };
                Ok(format!(
                    "设备: {} | 状态: {} | 写入速率: {} | 在途 I/O: {} | 采样: {} ms",
                    device.display_name,
                    status,
                    format_rate(sample.write_bytes_per_sec),
                    sample.in_flight_io,
                    sample.sample_duration_ms
                ))
            }
        }

        Commands::Release {
            pid,
            mode,
            handles,
            path,
            name,
        } => {
            let raw_handles = handles
                .as_deref()
                .map(parse_handles)
                .unwrap_or_default();
            let paths = path.into_iter().collect();
            let action: ReleaseAction = mode.into();
            release_pid(&engine, pid, name, action, raw_handles, paths)?;
            if json {
                to_json(&serde_json::json!({
                    "ok": true,
                    "pid": pid,
                    "action": action,
                }))
            } else {
                Ok(format!("已对进程 PID {pid} 执行释放动作 ({action:?})。"))
            }
        }

        Commands::Eject {
            drive,
            release_safe,
            force,
            ms,
        } => {
            let device = resolve_device(&engine, &drive)?;
            let outcome = safe_eject_device(
                &engine,
                &device,
                SafeEjectOptions {
                    release_safe,
                    force,
                    probe_ms: ms,
                },
            )?;
            if json {
                to_json(&outcome)
            } else {
                Ok(format!("[{}] {}", outcome.device_id, outcome.message))
            }
        }

        Commands::Delete {
            path,
            trash,
            release_safe,
        } => {
            let outcome = safe_delete_path(&engine, &path, trash, release_safe)?;
            if json {
                to_json(&outcome)
            } else {
                let verb = if outcome.moved_to_trash {
                    "已移入回收站"
                } else {
                    "已删除"
                };
                Ok(format!("{verb}: {}", outcome.path.display()))
            }
        }
    }
}

fn parse_handles(raw: &str) -> Vec<u64> {
    raw.split(',')
        .filter_map(|part| {
            let s = part.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                s.parse::<u64>().ok()
            }
        })
        .collect()
}

fn to_json<T: Serialize>(val: &T) -> Result<String, UnholdError> {
    serde_json::to_string_pretty(val)
        .map_err(|e| UnholdError::System(format!("JSON 序列化失败: {e}")))
}

fn format_scan_human(scan: &ScanResult) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "目标: {} | 占用进程: {} | 写速率: {} | 在途 I/O: {} | 耗时: {} ms",
        scan.target,
        scan.entries.len(),
        format_rate(scan.device_write_bps),
        scan.in_flight_io,
        scan.scan_duration_ms
    ));

    if scan.inaccessible_process_count > 0 {
        lines.push(format!(
            "提示: 因当前为普通用户权限，跳过了 {} 个高权限系统进程（可加 --elevate 进行深度扫描）。",
            scan.inaccessible_process_count
        ));
    }

    if scan.entries.is_empty() {
        lines.push("未发现当前用户下的占用进程。".into());
        return lines.join("\n");
    }

    for row in build_process_tree(&scan.entries) {
        let e = row.entry;
        let indent = "  ".repeat(row.depth);
        let badge = match e.risk {
            RiskLevel::Safe => "[绿/安全]",
            RiskLevel::Caution => "[黄/谨慎]",
            RiskLevel::ActiveWrite => "[红/写入中]",
        };
        let critical = if e.is_system_critical {
            " [系统关键]"
        } else {
            ""
        };
        let rate = if e.write_bytes_per_sec > 0 {
            format!(" | 写入 {}", format_rate(e.write_bytes_per_sec))
        } else {
            String::new()
        };
        let sample_path = e
            .locked_paths
            .first()
            .map(|p| format!(" -> {}", p.display()))
            .unwrap_or_default();

        lines.push(format!(
            "{indent}{badge} {} (PID {}, PPID {}){} | {}{}{}",
            e.name,
            e.pid,
            e.ppid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into()),
            critical,
            e.access_mode.label_zh(),
            rate,
            sample_path
        ));
    }

    lines.join("\n")
}
