//! 跨平台可单元测试的 Linux `/proc` 与 `/sys/block` 纯 Rust 解析器
//! （在 Windows/macOS 开发机上也可直接运行单元测试，保障国产信创 Linux 端零回归）

use crate::model::AccessMode;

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
}
