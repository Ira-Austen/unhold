use crate::linux_parsers::{parse_fdinfo_flags, parse_proc_maps_line, parse_proc_stat_ppid};
use crate::model::{AccessMode, LockEntry, LockTarget, ScanResult, UnholdError};
use crate::risk::{assess_entry_risk, is_system_critical_with_exe};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_LOCKED_PATHS_PER_ENTRY: usize = 16;

/// 零依赖纯 Rust `/proc` 解析器（默认免 root，自动统计无权访问进程数）
pub fn scan_target(target: &LockTarget) -> Result<ScanResult, UnholdError> {
    let started = Instant::now();
    target.validate_multiple()?;
    let prefixes: Vec<PathBuf> = target
        .root_paths()
        .into_iter()
        .map(|p| fs::canonicalize(&p).unwrap_or(p))
        .collect();

    // 没有挂载点时无需遍历 /proc。设备写入仍由核心层独立采样。
    if prefixes.is_empty() {
        return Ok(ScanResult {
            target: target.display_label(),
            probe_error: None,
            entries: Vec::new(),
            device_write_bps: 0,
            in_flight_io: 0,
            inaccessible_process_count: 0,
            inaccessible_pids: Vec::new(),
            scan_duration_ms: started.elapsed().as_millis() as u64,
        });
    }
    if matches!(target, LockTarget::File(_) | LockTarget::Directory(_)) && !prefixes[0].exists() {
        return Err(UnholdError::NotFound(target.display_label()));
    }

    let self_pid = std::process::id();
    let current_uid = unsafe { libc::geteuid() };
    let mut inaccessible_pids = Vec::new();
    let mut entries = Vec::new();

    let proc_dir =
        fs::read_dir("/proc").map_err(|e| UnholdError::System(format!("读取 /proc 失败: {e}")))?;

    for dir_entry in proc_dir.flatten() {
        let fname = dir_entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }

        let pid_dir = dir_entry.path();
        let proc_uid = fs::metadata(&pid_dir).map(|m| m.uid()).ok();
        let is_current_user = proc_uid == Some(current_uid);

        // 同一用户的进程也可能拒绝访问，统一计入跳过数。
        let fd_dir = pid_dir.join("fd");
        let fd_iter = match fs::read_dir(&fd_dir) {
            Ok(it) => Some(it),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                inaccessible_pids.push(pid);
                continue;
            }
            Err(_) => None,
        };

        let mut access_mode: Option<AccessMode> = None;
        let mut locked_paths = Vec::new();
        let mut seen_paths = HashSet::new();
        let mut locked_paths_truncated = false;
        let mut raw_handles = Vec::new();

        // 2. 检查当前工作目录 /proc/<pid>/cwd
        if let Ok(cwd) = fs::read_link(pid_dir.join("cwd")) {
            if path_matches_any(&cwd, &prefixes) {
                access_mode = Some(merge_opt(access_mode, AccessMode::WorkingDir));
                push_path(
                    &mut locked_paths,
                    &mut seen_paths,
                    &mut locked_paths_truncated,
                    cwd,
                );
            }
        }

        // 3. 检查打开的文件描述符 /proc/<pid>/fd/* 与 /proc/<pid>/fdinfo/<fd>
        if let Some(iter) = fd_iter {
            for fd_entry in iter.flatten() {
                let Ok(link_target) = fs::read_link(fd_entry.path()) else {
                    continue;
                };
                if !path_matches_any(&link_target, &prefixes) {
                    continue;
                }
                let fd_str = fd_entry.file_name();
                let fd_num = fd_str.to_str().and_then(|s| s.parse::<u64>().ok());
                let mode = fd_str
                    .to_str()
                    .and_then(|s| read_fdinfo_mode(&pid_dir.join("fdinfo").join(s)))
                    .unwrap_or(AccessMode::Unknown);

                access_mode = Some(merge_opt(access_mode, mode));
                push_path(
                    &mut locked_paths,
                    &mut seen_paths,
                    &mut locked_paths_truncated,
                    link_target,
                );
                if let Some(num) = fd_num {
                    if !raw_handles.contains(&num) {
                        raw_handles.push(num);
                    }
                }
            }
        }

        // 4. 检查内存映射文件 /proc/<pid>/maps
        if let Ok(maps) = fs::read_to_string(pid_dir.join("maps")) {
            for line in maps.lines() {
                if let Some((perms, mapped_path)) = parse_proc_maps_line(line) {
                    let p = PathBuf::from(mapped_path);
                    if path_matches_any(&p, &prefixes) {
                        let mode = if perms.contains('w') {
                            AccessMode::Write
                        } else {
                            AccessMode::MemoryMapped
                        };
                        access_mode = Some(merge_opt(access_mode, mode));
                        push_path(
                            &mut locked_paths,
                            &mut seen_paths,
                            &mut locked_paths_truncated,
                            p,
                        );
                    }
                }
            }
        }

        let Some(final_mode) = access_mode else {
            continue;
        };

        // 5. 提取进程元数据
        let name = fs::read_to_string(pid_dir.join("comm"))
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid-{pid}"));
        let stat = fs::read_to_string(pid_dir.join("stat")).ok();
        let ppid = stat.as_deref().and_then(parse_proc_stat_ppid);
        let started_at = stat
            .as_deref()
            .and_then(crate::linux_parsers::parse_proc_stat_start_time);
        let exe_path = fs::read_link(pid_dir.join("exe")).ok();
        let is_critical = is_system_critical_with_exe(&name, exe_path.as_deref(), pid);
        let risk = assess_entry_risk(final_mode, 0, 0, 0, is_critical);

        entries.push(LockEntry {
            pid,
            started_at,
            ppid,
            name,
            exe_path,
            user: proc_uid.map(|u| format!("uid:{u}")),
            is_current_user,
            is_system_critical: is_critical,
            access_mode: final_mode,
            risk,
            write_bytes_per_sec: 0,
            locked_paths,
            locked_paths_truncated,
            raw_handles,
        });
    }

    // 仅对有写权限或权限未知的进程采样 /proc/<pid>/io，
    // 防止只读/目录停留进程（如 dde-file-manager 写系统盘缓存）被误判为正在写入 U 盘
    let write_entries: Vec<u32> = entries
        .iter()
        .filter(|e| matches!(e.access_mode, AccessMode::Write | AccessMode::Unknown))
        .map(|e| e.pid)
        .collect();
    if !write_entries.is_empty() {
        let rates = sample_proc_io_write_bps(&write_entries, 120);
        for e in &mut entries {
            if matches!(e.access_mode, AccessMode::Write | AccessMode::Unknown) {
                if let Some(&bps) = rates.get(&e.pid) {
                    e.write_bytes_per_sec = bps;
                    e.risk = assess_entry_risk(e.access_mode, bps, 0, 0, e.is_system_critical);
                }
            }
        }
    }

    entries.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.pid.cmp(&b.pid)));
    // 设备级扫描的 device_write_bps 由块设备 /sys/block/<dev>/stat 探测提供，不叠加进程级全盘 I/O
    let device_write_bps = match target {
        LockTarget::Device(_) => 0,
        LockTarget::File(_) | LockTarget::Directory(_) | LockTarget::Multiple(_) => {
            entries.iter().map(|e| e.write_bytes_per_sec).sum()
        }
    };

    Ok(ScanResult {
        target: target.display_label(),
        probe_error: None,
        entries,
        device_write_bps,
        in_flight_io: 0,
        inaccessible_process_count: inaccessible_pids.len() as u32,
        inaccessible_pids,
        scan_duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn merge_opt(cur: Option<AccessMode>, next: AccessMode) -> AccessMode {
    match cur {
        Some(prev) => prev.merge(next),
        None => next,
    }
}

fn push_path(
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
    truncated: &mut bool,
    p: PathBuf,
) {
    if out.len() >= MAX_LOCKED_PATHS_PER_ENTRY {
        if !seen.contains(&p) {
            *truncated = true;
        }
        return;
    }
    if seen.insert(p.clone()) {
        out.push(p);
    }
}

fn path_matches_any(candidate: &Path, prefixes: &[PathBuf]) -> bool {
    let raw = candidate.to_string_lossy();
    let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
    let cand_path = Path::new(cleaned);
    prefixes
        .iter()
        .any(|pref| cand_path == pref || cand_path.starts_with(pref))
}

fn read_fdinfo_mode(path: &Path) -> Option<AccessMode> {
    let content = fs::read_to_string(path).ok()?;
    parse_fdinfo_flags(&content)
}

fn sample_proc_io_write_bps(entries: &[u32], duration_ms: u64) -> HashMap<u32, u64> {
    let mut first = HashMap::new();
    for &pid in entries {
        if let Some(wb) = read_proc_io_write_bytes(pid) {
            first.insert(pid, wb);
        }
    }
    if first.is_empty() {
        return HashMap::new();
    }
    let start = Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(duration_ms));
    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;

    let mut out = HashMap::new();
    for (pid, w1) in first {
        if let Some(w2) = read_proc_io_write_bytes(pid) {
            out.insert(pid, w2.saturating_sub(w1).saturating_mul(1000) / elapsed_ms);
        }
    }
    out
}

fn read_proc_io_write_bytes(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("write_bytes:") {
            return val.trim().parse::<u64>().ok();
        }
    }
    None
}
