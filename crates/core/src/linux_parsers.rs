//! 跨平台可单元测试的 Linux `/proc` 与 `/sys/block` 纯 Rust 解析器
//! （在 Windows/macOS 开发机上也可直接运行单元测试，保障国产信创 Linux 端零回归）

use crate::model::AccessMode;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthorizationFailure {
    DeveloperMode,
    Cancelled,
    MissingAgent,
    Denied,
}

impl AuthorizationFailure {
    pub fn message(&self) -> &'static str {
        match self {
            Self::DeveloperMode => {
                "系统未授予 root 权限，可能不会显示密码框。请在「控制中心 → 通用 → 开发者模式」查看 root 授权状态，按系统提示操作。受管设备请联系管理员。"
            }
            Self::Cancelled => "已取消管理员授权",
            Self::MissingAgent => {
                "未检测到可用的桌面认证代理（Polkit Agent），无法弹出密码框。请检查桌面认证服务或重新登录图形会话。"
            }
            Self::Denied => {
                "系统未批准管理员授权。请检查当前账户的授权策略，受管设备请联系管理员。"
            }
        }
    }
}

/// 部分桌面包装程序只输出拒绝原因，退出码不足以判断是否获得授权。
pub fn authorization_failure(code: Option<i32>, text: &str) -> Option<AuthorizationFailure> {
    use AuthorizationFailure::*;
    let lower = text.to_ascii_lowercase();
    if lower.contains("developer mode")
        || lower.contains("no root privileges")
        || text.contains("开发者模式")
        || (text.contains("控制中心") && (lower.contains("root") || text.contains("权限")))
    {
        Some(DeveloperMode)
    } else if code == Some(126)
        || lower.contains("dismissed")
        || lower.contains("canceled")
        || lower.contains("cancelled")
    {
        Some(Cancelled)
    } else if lower.contains("no authentication agent")
        || lower.contains("authentication agent not found")
        || lower.contains("cannot open /dev/tty")
    {
        Some(MissingAgent)
    } else if lower.contains("not authorized") || lower.contains("not authorised") {
        Some(Denied)
    } else {
        None
    }
}

/// 解析 `/proc/<pid>/fdinfo/<fd>` 中的 `flags:` 八进制权限位
pub fn parse_fdinfo_flags(content: &str) -> Option<AccessMode> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("flags:") {
            let octal = rest.trim();
            if let Ok(flags) = u32::from_str_radix(octal, 8) {
                return Some(if (flags & 0o3) != 0 {
                    AccessMode::Write
                } else {
                    AccessMode::ReadOnly
                });
            }
        }
    }
    None
}

/// 解析 `/proc/<pid>/stat` 提取 PPID（正确处理进程名含空格与括号的情况）
pub fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim();
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

/// 第 22 个字段为启动时刻，进程名可能含空格和括号。
pub fn parse_proc_stat_start_time(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// 解析 `/proc/<pid>/maps` 单行，返回 `(权限段, 映射文件路径)`
pub fn parse_proc_maps_line(line: &str) -> Option<(&str, &str)> {
    let mut rest = line.trim_start();
    let mut perms = "";
    for i in 0..5 {
        let (field, tail) = rest.split_at(rest.find(char::is_whitespace)?);
        if i == 1 {
            perms = field;
        }
        rest = tail.trim_start();
    }
    let path = rest.strip_suffix(" (deleted)").unwrap_or(rest);
    if path.starts_with('/') {
        Some((perms, path))
    } else {
        None
    }
}

/// 解析 `/sys/block/<dev>/stat`：
/// 字段 7 (0-indexed: 6) 为 `sectors_written`，字段 9 (0-indexed: 8) 为 `in_flight`
pub fn parse_sys_block_stat(content: &str) -> Option<(u64, u64)> {
    let fields: Vec<&str> = content.split_whitespace().collect();
    if fields.len() < 9 {
        return None;
    }
    let sectors_written = fields[6].parse::<u64>().ok()?;
    let in_flight = fields[8].parse::<u64>().ok()?;
    Some((sectors_written, in_flight))
}

/// 解析 `/proc/meminfo`，返回 `Dirty + Writeback` 待落盘脏页总字节数
pub fn parse_proc_meminfo_dirty_bytes(content: &str) -> u64 {
    let mut dirty_kb = 0u64;
    let mut writeback_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Dirty:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                dirty_kb = kb;
            }
        } else if let Some(rest) = line.strip_prefix("Writeback:")
            && let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
        {
            writeback_kb = kb;
        }
    }
    dirty_kb.saturating_add(writeback_kb).saturating_mul(1024)
}

/// 解析 `/proc/<pid>/cgroup`，提取托管该进程的 systemd `.service` 单元名及是否为用户级服务。
/// 兼容 cgroup v1 (`1:name=systemd:...`) 与 cgroup v2 (`0::...`)，忽略外层 `user@UID.service`。
pub fn parse_proc_cgroup_service(content: &str) -> Option<(String, bool)> {
    for line in content.lines() {
        let mut parts = line.splitn(3, ':');
        let _hier = parts.next()?;
        let controller = parts.next()?;
        let path = parts.next()?.trim();
        if !controller.is_empty() && !controller.contains("systemd") {
            continue;
        }
        let leaf = path.rsplit('/').find(|seg| !seg.is_empty())?;
        if leaf.ends_with(".service") && !leaf.starts_with("user@") {
            let is_user = path.contains("/user@") || path.contains("user.slice/");
            return Some((leaf.to_string(), is_user));
        }
    }
    None
}

/// 解析 `/proc/<pid>/stat` 判断进程是否已进入僵尸/死亡状态（此时 fd 与挂载引用均已释放）
pub fn parse_proc_stat_is_dead_or_zombie(stat: &str) -> bool {
    let Some((_, after)) = stat.rsplit_once(')') else {
        return false;
    };
    let Some(state) = after.split_whitespace().next() else {
        return false;
    };
    matches!(state, "Z" | "X" | "x")
}

/// 仅接受文件管理器显示的完整绝对路径。目录简称不足以区分不同挂载点。
pub fn window_title_matches_paths(title: &str, paths: &[std::path::PathBuf]) -> bool {
    let shown = [" - ", " — ", " – "]
        .iter()
        .find_map(|sep| {
            let (path, app) = title.rsplit_once(sep)?;
            matches!(
                app,
                "Files"
                    | "File Manager"
                    | "文件管理器"
                    | "文件"
                    | "Dolphin"
                    | "Thunar"
                    | "Nautilus"
                    | "Nemo"
                    | "Caja"
                    | "PCManFM"
                    | "Peony"
            )
            .then_some(path)
        })
        .unwrap_or(title);
    if !shown.starts_with('/') || shown.split('/').any(|part| matches!(part, "." | "..")) {
        return false;
    }
    paths.iter().filter_map(|p| p.to_str()).any(|path| {
        let root = path.trim_end_matches('/');
        root.starts_with('/')
            && shown
                .strip_prefix(root)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fdinfo_readonly_and_write_flags() {
        let ro = "pos:\t0\nflags:\t0100000\nmnt_id:\t42\n";
        let rw = "pos:\t512\nflags:\t0100002\nmnt_id:\t42\n";
        let wo = "pos:\t0\nflags:\t0100001\n";
        assert_eq!(parse_fdinfo_flags(ro), Some(AccessMode::ReadOnly));
        assert_eq!(parse_fdinfo_flags(rw), Some(AccessMode::Write));
        assert_eq!(parse_fdinfo_flags(wo), Some(AccessMode::Write));
    }

    #[test]
    fn parses_proc_stat_ppid_with_spaces_and_parens() {
        let stat = "12345 (my (weird) app) S 678 12345 678 0 -1";
        assert_eq!(parse_proc_stat_ppid(stat), Some(678));
        assert_eq!(parse_proc_stat_start_time(stat), None);
        assert_eq!(
            parse_proc_stat_start_time(
                "42 (a ) b) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 987 23"
            ),
            Some(987)
        );
    }

    #[test]
    fn parses_proc_maps_lines() {
        let ro_line = "7f1234000000-7f1234010000 r-xp 00000000 08:11 123 /media/uos/USB/libfoo.so";
        let rw_line = "7f1234010000-7f1234020000 rw-p 00010000 08:11 123 /media/uos/USB/data.db";
        let anon_line = "7f1234020000-7f1234030000 rw-p 00000000 00:00 0 [heap]";
        assert_eq!(
            parse_proc_maps_line(ro_line),
            Some(("r-xp", "/media/uos/USB/libfoo.so"))
        );
        assert_eq!(
            parse_proc_maps_line(rw_line),
            Some(("rw-p", "/media/uos/USB/data.db"))
        );
        assert_eq!(
            parse_proc_maps_line("a-b rw-s 0 00:01 1    /media/My USB/a  b (deleted)"),
            Some(("rw-s", "/media/My USB/a  b"))
        );
        assert_eq!(parse_proc_maps_line("a-b rw-p 0 00:00 0"), None);
        assert_eq!(parse_proc_maps_line(anon_line), None);
    }

    #[test]
    fn parses_sys_block_stat_fields() {
        let sample =
            "   1200     45   98304    420    890     12  65536    910      3    500   1330";
        assert_eq!(parse_sys_block_stat(sample), Some((65536, 3)));
    }

    #[test]
    fn parses_proc_meminfo_dirty_and_writeback() {
        let sample = "MemTotal:       16384000 kB\nDirty:             12288 kB\nWriteback:          4096 kB\n";
        assert_eq!(
            parse_proc_meminfo_dirty_bytes(sample),
            (12288 + 4096) * 1024
        );
    }

    #[test]
    fn parses_proc_cgroup_systemd_service_v1_and_v2() {
        let v1_user = "11:memory:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/user@1000.service/gvfs-udisks2-volume-monitor.service\n";
        assert_eq!(
            parse_proc_cgroup_service(v1_user),
            Some(("gvfs-udisks2-volume-monitor.service".into(), true))
        );

        let v1_sys = "1:name=systemd:/system.slice/deepin-anything-server.service\n";
        assert_eq!(
            parse_proc_cgroup_service(v1_sys),
            Some(("deepin-anything-server.service".into(), false))
        );

        let v2_user =
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tracker-miner-fs.service\n";
        assert_eq!(
            parse_proc_cgroup_service(v2_user),
            Some(("tracker-miner-fs.service".into(), true))
        );

        let desktop_scope = "1:name=systemd:/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(parse_proc_cgroup_service(desktop_scope), None);

        let bare_user_mgr = "0::/user.slice/user-1000.slice/user@1000.service\n";
        assert_eq!(parse_proc_cgroup_service(bare_user_mgr), None);
    }

    #[test]
    fn detects_zombie_state() {
        assert!(parse_proc_stat_is_dead_or_zombie("42 (app) Z 1 42 42"));
        assert!(parse_proc_stat_is_dead_or_zombie("42 (my (app)) X 1 42 42"));
        assert!(!parse_proc_stat_is_dead_or_zombie("42 (app) S 1 42 42"));
    }

    #[test]
    fn window_titles_require_absolute_paths_and_directory_boundaries() {
        let paths = [std::path::PathBuf::from("/media/user/Data/")];
        for title in [
            "/media/user/Data",
            "/media/user/Data - Files",
            "/media/user/Data/项目文档 — 文件管理器",
            "/media/user/Data/project - 2026",
        ] {
            assert!(window_title_matches_paths(title, &paths), "{title}");
        }
        for title in [
            "Data",
            "Data - Files",
            "/home/user/Data - Files",
            "/home/user/Database - Files",
            "/media/user/Database",
            "/media/user/Data - Copy",
            "/media/user/data",
            "/media/user/Data/../Other",
            "/backup/media/user/Data",
            "搜索 /media/user/Data",
        ] {
            assert!(!window_title_matches_paths(title, &paths), "{title}");
        }
        assert!(!window_title_matches_paths("/home/user", &["/".into()]));
    }
}
