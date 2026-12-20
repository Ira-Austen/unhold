use crate::model::{AccessMode, LockEntry, ReleaseAction, RiskLevel};
use std::collections::{HashMap, HashSet};

/// 禁止直接强杀的系统关键进程（小写匹配）
const SYSTEM_CRITICAL_NAMES: &[&str] = &[
    // Windows 核心进程与桌面外壳
    "system",
    "registry",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "memory compression",
    "ntoskrnl.exe",
    // Linux / 国产桌面核心进程
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "udisksd",
    "udevd",
    "systemd-udevd",
    "systemd-journald",
    "systemd-journal", // /proc/<pid>/comm 15 字节截断
    "polkitd",
    "xorg",
    "xwayland",
    "kwin_x11",
    "kwin_wayland",
    "dde-desktop",
    "dde-dock",
    "dde-session-daemon",
    "dde-session-dae", // /proc/<pid>/comm 15 字节截断
    "ukui-panel",
    "ukui-session",
    "peony-qt-desktop",
    "peony-qt-deskto", // /proc/<pid>/comm 15 字节截断
];

/// 文件管理器进程名（可通过关窗而非强杀释放）
const EXPLORER_LIKE_NAMES: &[&str] = &[
    "explorer.exe",
    "dde-file-manager",
    "dde-file-manage", // /proc/<pid>/comm 可能只保留前 15 个字节
    "peony",
    "nautilus",
    "dolphin",
    "thunar",
    "nemo",
    "caja",
    "pcmanfm",
];

pub fn is_system_critical_process(name: &str, pid: u32) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    SYSTEM_CRITICAL_NAMES.contains(&lower.as_str())
}

pub fn is_system_critical_with_exe(
    name: &str,
    exe_path: Option<&std::path::Path>,
    pid: u32,
) -> bool {
    if is_system_critical_process(name, pid) {
        return true;
    }
    exe_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| is_system_critical_process(n, pid))
}

pub fn is_explorer_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    EXPLORER_LIKE_NAMES.contains(&lower.as_str())
}

/// 综合评估单条占用记录的风险等级
pub fn assess_entry_risk(
    access_mode: AccessMode,
    process_write_bps: u64,
    device_write_bps: u64,
    in_flight_io: u64,
    is_system_critical: bool,
) -> RiskLevel {
    if process_write_bps > 0 {
        return RiskLevel::ActiveWrite;
    }
    if matches!(access_mode, AccessMode::Write | AccessMode::Unknown)
        && (device_write_bps > 0 || in_flight_io > 0)
    {
        return RiskLevel::ActiveWrite;
    }
    if matches!(access_mode, AccessMode::Write | AccessMode::Unknown) || is_system_critical {
        return RiskLevel::Caution;
    }
    RiskLevel::Safe
}

/// 为占用条目推荐最温和且安全的释放动作
pub fn recommended_action(entry: &LockEntry) -> Option<ReleaseAction> {
    if entry.risk == RiskLevel::ActiveWrite
        || entry.access_mode == AccessMode::Unknown
        || entry.started_at.is_none()
        || !entry.is_current_user
        // 磁盘空闲时，编辑器也可能保有尚未保存的其他文档。
        || crate::office::app_name(entry).is_some()
    {
        return None;
    }
    if is_explorer_process(&entry.name) {
        return Some(ReleaseAction::CloseExplorerWindow);
    }
    if entry.is_system_critical {
        return None;
    }
    Some(ReleaseAction::GracefulClose)
}

/// 父进程树节点（供 CLI 缩进展示与 GUI 列表层级显示）
#[derive(Debug, Clone)]
pub struct ProcessTreeRow<'a> {
    pub entry: &'a LockEntry,
    pub depth: usize,
}

/// 按父进程关系整理出扁平有序的树形视图
pub fn build_process_tree(entries: &[LockEntry]) -> Vec<ProcessTreeRow<'_>> {
    let by_pid: HashMap<u32, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.pid, idx))
        .collect();

    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut roots: Vec<usize> = Vec::new();

    for (idx, entry) in entries.iter().enumerate() {
        if let Some(ppid) = entry.ppid
            && ppid != entry.pid
            && by_pid.contains_key(&ppid)
        {
            children.entry(ppid).or_default().push(idx);
            continue;
        }
        roots.push(idx);
    }

    // 风险高的排前面，方便用户一眼看到红色高危项
    roots.sort_by(|&a, &b| {
        entries[b]
            .risk
            .cmp(&entries[a].risk)
            .then_with(|| entries[a].pid.cmp(&entries[b].pid))
    });

    let mut out = Vec::with_capacity(entries.len());
    let mut visited = HashSet::with_capacity(entries.len());

    fn dfs<'a>(
        idx: usize,
        depth: usize,
        entries: &'a [LockEntry],
        children: &HashMap<u32, Vec<usize>>,
        visited: &mut HashSet<usize>,
        out: &mut Vec<ProcessTreeRow<'a>>,
    ) {
        if !visited.insert(idx) {
            return;
        }
        let entry = &entries[idx];
        out.push(ProcessTreeRow { entry, depth });
        if let Some(kids) = children.get(&entry.pid) {
            for &kid in kids {
                dfs(kid, depth + 1, entries, children, visited, out);
            }
        }
    }

    for root in roots {
        dfs(root, 0, entries, &children, &mut visited, &mut out);
    }
    for idx in 0..entries.len() {
        if !visited.contains(&idx) {
            dfs(idx, 0, entries, &children, &mut visited, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_entry(
        pid: u32,
        ppid: Option<u32>,
        name: &str,
        mode: AccessMode,
        risk: RiskLevel,
    ) -> LockEntry {
        LockEntry {
            pid,
            started_at: Some(1),
            ppid,
            name: name.to_string(),
            exe_path: None,
            user: None,
            is_current_user: true,
            is_system_critical: is_system_critical_process(name, pid),
            access_mode: mode,
            risk,
            write_bytes_per_sec: 0,
            locked_paths: vec![],
            locked_paths_truncated: false,
            raw_handles: vec![],
        }
    }

    #[test]
    fn risk_assessment_blocks_active_writes() {
        assert_eq!(
            assess_entry_risk(AccessMode::Unknown, 0, 0, 0, false),
            RiskLevel::Caution
        );
        assert_eq!(
            AccessMode::ReadOnly.merge(AccessMode::Unknown),
            AccessMode::Unknown
        );
        assert_eq!(
            assess_entry_risk(AccessMode::Write, 1024, 0, 0, false),
            RiskLevel::ActiveWrite
        );
        assert_eq!(
            assess_entry_risk(AccessMode::Write, 0, 4096, 0, false),
            RiskLevel::ActiveWrite
        );
        assert_eq!(
            assess_entry_risk(AccessMode::Write, 0, 0, 2, false),
            RiskLevel::ActiveWrite
        );
        assert_eq!(
            assess_entry_risk(AccessMode::Write, 0, 0, 0, false),
            RiskLevel::Caution
        );
        assert_eq!(
            assess_entry_risk(AccessMode::WorkingDir, 0, 0, 0, false),
            RiskLevel::Safe
        );
        assert_eq!(
            assess_entry_risk(AccessMode::ReadOnly, 0, 0, 0, true),
            RiskLevel::Caution
        );
    }

    #[test]
    fn explorer_gets_close_window_recommendation() {
        let e = dummy_entry(
            100,
            None,
            "explorer.exe",
            AccessMode::WorkingDir,
            RiskLevel::Caution,
        );
        assert!(e.is_system_critical);
        assert_eq!(
            recommended_action(&e),
            Some(ReleaseAction::CloseExplorerWindow)
        );
    }

    #[test]
    fn process_tree_orders_parents_and_children() {
        let entries = vec![
            dummy_entry(
                200,
                Some(100),
                "child.exe",
                AccessMode::ReadOnly,
                RiskLevel::Safe,
            ),
            dummy_entry(
                100,
                None,
                "parent.exe",
                AccessMode::Write,
                RiskLevel::ActiveWrite,
            ),
        ];
        let tree = build_process_tree(&entries);
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].entry.pid, 100);
        assert_eq!(tree[0].depth, 0);
        assert_eq!(tree[1].entry.pid, 200);
        assert_eq!(tree[1].depth, 1);
    }
}
