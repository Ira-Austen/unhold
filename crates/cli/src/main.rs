mod elevate;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use unhold_core::model::{
    LockTarget, ReleaseAction, RiskLevel, ScanResult, UnholdError, format_rate,
};
use unhold_core::risk::build_process_tree;
use unhold_core::traits::{DeviceProvider, IoActivityProbe};
use unhold_core::{
    PlatformEngine, SafeEjectOptions, is_wow64_environment, release_pid, resolve_device,
    safe_delete_path, safe_eject_device,
};

#[derive(Parser, Debug)]
#[command(
    name = "unhold-cli",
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
        /// 文件路径、文件夹路径或盘符（如 E: / /media/user/USB），支持多个路径合并扫描
        #[arg(required = true)]
        target: Vec<String>,
        /// 权限不足时通过 UAC / pkexec 发起管理员深度扫描
        #[arg(long)]
        elevate: bool,
        /// 仅扫描文件或目录，保留原路径范围
        #[arg(long, conflicts_with = "device")]
        path_only: bool,
        /// 只允许设备目标，设备已移除时直接报错
        #[arg(long)]
        device: bool,
    },

    /// 检测指定磁盘当前实时写入速率与在途 I/O
    Probe {
        /// 盘符或设备路径（如 E: / sdb）
        drive: String,
        /// 采样时间（毫秒）
        #[arg(long, default_value_t = 500)]
        ms: u64,
    },

    /// 核对目标和进程身份后按指定方式释放占用
    Release {
        #[arg(long)]
        pid: u32,
        #[arg(long, value_enum)]
        mode: ReleaseModeArg,
        /// 仅 mode=handle 时使用，逗号分隔的句柄值（支持 0x 十六进制或十进制）
        #[arg(long)]
        handles: Option<String>,
        /// 释放前用于重新核对占用的目标盘符或路径
        #[arg(long)]
        path: PathBuf,
        /// 可选进程名，必须与扫描结果匹配
        #[arg(long)]
        name: Option<String>,
    },

    /// 执行刷盘并安全弹出设备
    Eject {
        /// 盘符或设备路径
        drive: String,
        /// 尝试温和关闭当前用户的空闲占用与目标文件管理器窗口
        #[arg(long)]
        release_safe: bool,
        /// 温和关闭失败时允许强制结束空闲的谨慎级进程，可能丢失未保存的内容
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
struct JsonErrorEnvelope<'a> {
    ok: bool,
    exit_code: i32,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan: Option<&'a ScanResult>,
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
            if let Err(e) = emit_output(&rendered, output_file.as_ref()) {
                eprintln!("写入输出失败，{e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = err.exit_code();
            if json_mode {
                let scan = match &err {
                    UnholdError::Busy { scan, .. }
                    | UnholdError::ActiveWriteBlocked { scan, .. } => scan.as_deref(),
                    _ => None,
                };
                let envelope = JsonErrorEnvelope {
                    ok: false,
                    exit_code: code,
                    error: err.to_string(),
                    scan,
                };
                let payload = serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| {
                    serde_json::json!({
                        "ok": false,
                        "exit_code": code,
                        "error": envelope.error,
                    })
                    .to_string()
                });
                if let Err(e) = emit_output(&payload, output_file.as_ref()) {
                    eprintln!("写入错误报告失败，{e}。原错误为 {err}");
                }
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

fn emit_output(text: &str, output_file: Option<&PathBuf>) -> std::io::Result<()> {
    if let Some(path) = output_file {
        return std::fs::write(path, text);
    }
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{text}")?;
    stdout.flush()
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
                let space = d.space_summary_zh();
                let fs = d
                    .file_system
                    .as_deref()
                    .map(|f| format!(" | {f}"))
                    .unwrap_or_default();
                lines.push(format!(
                    "[{}] {} | {}{} | 挂载: {} | 容量: {}",
                    d.id,
                    d.display_name,
                    d.kind.label_zh(),
                    fs,
                    if mounts.is_empty() {
                        "未挂载"
                    } else {
                        &mounts
                    },
                    space
                ));
            }
            Ok(lines.join("\n"))
        }

        Commands::Scan {
            target,
            elevate,
            path_only,
            device,
        } => {
            if device && target.len() > 1 {
                return Err(UnholdError::Unsupported(
                    "--device 模式仅支持指定单个设备目标".into(),
                ));
            }
            let result = if elevate {
                let mut args = vec!["scan".to_string()];
                if path_only {
                    args.push("--path-only".into());
                }
                if device {
                    args.push("--device".into());
                }
                args.extend(target);
                let raw = elevate::run_elevated_cli(&args)?;
                serde_json::from_str::<ScanResult>(&raw)
                    .map_err(|e| UnholdError::System(format!("解析提权扫描结果失败，{e}")))?
            } else {
                let lock_target = if target.len() > 1 {
                    LockTarget::from_paths(target.into_iter().map(PathBuf::from).collect())
                } else {
                    let only = target.into_iter().next().unwrap_or_default();
                    if path_only {
                        LockTarget::from_path(only)
                    } else if device {
                        LockTarget::Device(resolve_device(&engine, &only)?)
                    } else {
                        unhold_core::resolve_target(&engine, &only)?
                    }
                };
                unhold_core::scan_with_activity(&engine, &lock_target, 500)?
            };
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
                let status = if sample.write_bytes_per_sec > 0 {
                    "活跃写入中 (高危)"
                } else if sample.in_flight_io > 0 {
                    "存在在途 I/O"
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
            let raw_handles = match (mode, handles) {
                (ReleaseModeArg::Handle, Some(raw)) => parse_handles(&raw)?,
                (ReleaseModeArg::Handle, None) => {
                    return Err(UnholdError::System("断开句柄必须指定 --handles".into()));
                }
                (_, Some(_)) => {
                    return Err(UnholdError::System(
                        "--handles 仅适用于 --mode handle".into(),
                    ));
                }
                (_, None) => Vec::new(),
            };
            let paths = vec![path];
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

fn parse_handles(raw: &str) -> Result<Vec<u64>, UnholdError> {
    raw.split(',')
        .map(|part| {
            let s = part.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                s.parse::<u64>().ok()
            }
            .filter(|h| *h != 0)
            .ok_or_else(|| UnholdError::System(format!("无效句柄值 {s:?}")))
        })
        .collect()
}

fn to_json<T: Serialize>(val: &T) -> Result<String, UnholdError> {
    serde_json::to_string_pretty(val)
        .map_err(|e| UnholdError::System(format!("JSON 序列化失败: {e}")))
}

fn format_scan_human(scan: &ScanResult) -> String {
    let mut lines = vec![unhold_core::format_scan_summary(scan)];

    if let Some(err) = &scan.probe_error {
        lines.push(format!("设备写入状态未知，{err}"));
    }
    if scan.inaccessible_process_count > 0 {
        lines.push(format!(
            "有 {} 个进程无法访问，扫描结果可能不完整。普通用户可加 --elevate 进行深度扫描。",
            scan.inaccessible_process_count
        ));
    }

    if scan.entries.is_empty() {
        lines.push("在可访问的进程中未发现占用。".into());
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
            e.ppid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            critical,
            e.access_mode.label_zh(),
            rate,
            sample_path
        ));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_output_fails() {
        let path = std::env::temp_dir()
            .join(format!("unhold-no-such-dir-{}", std::process::id()))
            .join("result.json");
        assert!(emit_output("{}", Some(&path)).is_err());
    }
    #[test]
    fn scan_modes_are_exclusive() {
        assert!(Cli::try_parse_from(["unhold", "scan", "--path-only", "--device", "x"]).is_err());
        assert!(
            Cli::try_parse_from(["unhold", "scan", "--path-only", "x", "--elevate", "--json"])
                .is_ok()
        );
        assert!(
            Cli::try_parse_from(["unhold", "scan", "--path-only", "a.txt", "b.txt", "--json"])
                .is_ok()
        );
    }
    #[test]
    fn handles_must_all_be_valid() {
        assert_eq!(parse_handles("0x10, 24").unwrap(), [16, 24]);
        for invalid in ["", "0", "1,", "1,xx", "0XG"] {
            assert!(parse_handles(invalid).is_err());
        }
    }
}
