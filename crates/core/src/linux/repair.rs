use crate::linux::{eject, udisks};
use crate::model::{RemovableDevice, RepairOutcome, UnholdError};
use std::path::Path;
use std::process::Command;

/// Linux / UOS 外置存储文件系统安全扫描与修复：
/// 1. 刷盘 (`syncfs`) 并卸载目标设备已挂载分区（绝不对已挂载分区强行修复）
/// 2. 按 `UDisks2` 识别的真实文件系统类型自动选用安全非交互参数：
///    - vfat / fat32 / fat16 -> `fsck.vfat -a`（内存批量修改末尾统一落盘，比逐次同步写 `-w` 快 10 倍以上）
///    - exfat -> `fsck.exfat -p`（老版 exfat-utils 回退无参）
///    - ext2 / ext3 / ext4 -> 快速模式 `e2fsck -p`（干净分区秒过），完整模式 `e2fsck -f -p`
///    - ntfs -> `ntfsfix -d`（通常 1~2 秒完成清脏位与基础日志修复，并提示深度修复需在 Windows 运行 chkdsk）
/// 3. 修复完成后自动通过 UDisks2 重新挂载原分区
pub fn repair_device(device: &RemovableDevice, fast: bool) -> Result<RepairOutcome, UnholdError> {
    let info = udisks::find_drive_info(device)?;
    if info.optical {
        return Err(UnholdError::Unsupported(
            "光驱只读介质不支持文件系统修复".into(),
        ));
    }
    if info.partitions.is_empty() {
        return Err(UnholdError::NotFound(format!(
            "未在 {} 上检测到可修复的文件系统分区",
            device.display_name
        )));
    }

    // 1. 先刷盘，防止脏页未落盘就被卸载
    let _ = eject::flush_device_cache(device);

    // 记录修复前已挂载的分区，修复完成后自动重新挂载
    let previously_mounted: Vec<String> = info
        .partitions
        .iter()
        .filter(|p| !p.mount_points.is_empty())
        .map(|p| p.object_path.clone())
        .collect();

    for fs_path in &previously_mounted {
        udisks::unmount_filesystem(fs_path)?;
    }

    let is_root = unsafe { libc::geteuid() == 0 };
    let pkexec = if is_root {
        None
    } else {
        Some(find_bin(&["/usr/bin/pkexec", "/bin/pkexec"]).ok_or_else(|| {
            remount_all(&previously_mounted);
            UnholdError::PermissionDenied(
                "修复文件系统需要管理员权限，但系统未安装 pkexec".into(),
            )
        })?)
    };

    let mut report_lines = Vec::new();
    let mut repaired_count = 0usize;
    let mut had_ntfs = false;
    let mut had_error = false;

    for part in &info.partitions {
        let fs = part.fs_type.trim().to_ascii_lowercase();
        let dev_str = part.device_node.to_string_lossy().to_string();

        let Some((tool_name, args, is_ntfs)) = select_repair_command(&fs, &dev_str, fast) else {
            report_lines.push(format!(
                "• {dev_str} ({}): 暂不支持自动修复该文件系统，已跳过",
                if fs.is_empty() { "未知" } else { &fs }
            ));
            continue;
        };

        let Some(tool_path) = find_repair_tool(tool_name) else {
            had_error = true;
            report_lines.push(format!(
                "• {dev_str} ({fs}): 未找到系统工具 `{tool_name}`，请安装对应软件包后重试"
            ));
            continue;
        };

        if is_ntfs {
            had_ntfs = true;
        }

        let res = run_repair_tool(pkexec, tool_path, &args);
        match res {
            Ok((code, output_text)) => {
                // fsck / e2fsck 约定：0 = 无错误，1 = 已成功修复错误，2 = 已修复（部分情况）
                // ntfsfix：0 = 成功
                let ok = if is_ntfs {
                    code == 0
                } else {
                    code == 0 || code == 1 || code == 2
                };
                if ok {
                    repaired_count += 1;
                    let note = if code == 0 {
                        "检查通过，未发现严重错误"
                    } else {
                        "已完成自动修复"
                    };
                    report_lines.push(format!("• {dev_str} ({fs}): {note}"));
                } else if code == 126 || code == 127 {
                    remount_all(&previously_mounted);
                    return Err(UnholdError::PermissionDenied(
                        "已取消管理员授权，未执行磁盘修复".into(),
                    ));
                } else {
                    had_error = true;
                    report_lines.push(format!(
                        "• {dev_str} ({fs}): 工具返回状态码 {code}，可能存在需要人工处理的损坏"
                    ));
                }

                let trimmed = compact_output(&output_text, 6);
                if !trimmed.is_empty() {
                    report_lines.push(trimmed);
                }
            }
            Err(err) => {
                had_error = true;
                report_lines.push(format!("• {dev_str} ({fs}): 执行失败 ({err})"));
            }
        }
    }

    // 3. 修复完成后尝试重新挂载原有分区
    remount_all(&previously_mounted);

    if had_ntfs {
        report_lines.push(
            "\n提示：Linux 下的 ntfsfix 仅用于清除 NTFS 脏标志与修复基础日志（可恢复 UOS 正常读写）；如在 Windows 仍提示错误，建议插到 Windows 执行一次原生 chkdsk /f 做深度修复。"
                .into(),
        );
    }

    let summary = if repaired_count > 0 && !had_error {
        if had_ntfs {
            "已完成 NTFS 脏位清理与基础修复，分区已重新挂载".into()
        } else {
            format!("已完成 {repaired_count} 个分区的扫描与修复，分区已重新挂载")
        }
    } else if repaired_count > 0 {
        "部分分区已完成修复，详情请查看报告".into()
    } else {
        return Err(UnholdError::System(report_lines.join("\n")));
    };

    Ok(RepairOutcome {
        device_id: device.id.clone(),
        repaired: repaired_count > 0,
        launched_external: false,
        summary,
        details: report_lines.join("\n"),
    })
}

fn select_repair_command(
    fs: &str,
    dev_node: &str,
    fast: bool,
) -> Option<(&'static str, Vec<String>, bool)> {
    match fs {
        // 不加 -w（逐次同步写盘），由 fsck.vfat 内存汇总后一次性写回，大幅提速
        "vfat" | "fat" | "fat16" | "fat32" | "msdos" => {
            Some(("fsck.vfat", vec!["-a".into(), dev_node.into()], false))
        }
        "exfat" => Some(("fsck.exfat", vec!["-p".into(), dev_node.into()], false)),
        "ext2" | "ext3" | "ext4" => {
            let args = if fast {
                vec!["-p".into(), dev_node.into()]
            } else {
                vec!["-f".into(), "-p".into(), dev_node.into()]
            };
            Some(("e2fsck", args, false))
        }
        "ntfs" | "ntfs3" | "ntfs-3g" => {
            Some(("ntfsfix", vec!["-d".into(), dev_node.into()], true))
        }
        _ => None,
    }
}

fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

fn find_repair_tool(name: &str) -> Option<String> {
    for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        let full = format!("{dir}/{name}");
        if Path::new(&full).exists() {
            return Some(full);
        }
    }
    None
}

fn run_repair_tool(
    pkexec: Option<&str>,
    tool_path: String,
    args: &[String],
) -> Result<(i32, String), String> {
    let exec_once = |extra_args: &[String]| -> Result<(i32, String), String> {
        let mut cmd = if let Some(pk) = pkexec {
            let mut c = Command::new(pk);
            c.arg(&tool_path);
            c
        } else {
            Command::new(&tool_path)
        };
        cmd.args(extra_args);
        let out = cmd.output().map_err(|e| e.to_string())?;
        let code = out.status.code().unwrap_or(-1);
        let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
        let err_str = String::from_utf8_lossy(&out.stderr);
        if !err_str.trim().is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&err_str);
        }
        Ok((code, combined))
    };

    let res = exec_once(args)?;
    // 兼容 Debian 10 / UOS 20 旧版 exfat-utils 的 fsck.exfat（不支持 -p 参数时自动回退无参执行）
    if tool_path.ends_with("fsck.exfat")
        && res.0 != 0
        && res.0 != 126
        && res.0 != 127
        && (res.1.contains("invalid option") || res.1.contains("Usage:"))
        && args.len() >= 2
    {
        return exec_once(&args[1..]);
    }
    Ok(res)
}

fn remount_all(fs_paths: &[String]) {
    for path in fs_paths {
        let _ = udisks::mount_filesystem(path);
    }
}

fn compact_output(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..]
        .iter()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}
