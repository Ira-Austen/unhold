//! 对办公软件和文本编辑器共用文档保护。扩展名只用于显示和定位，不能用来判断进程能否退出。
use crate::model::{LockEntry, UnholdError};
use std::path::{Path, PathBuf};

/// 进程显示名可能被修改或截断，同时检查可执行文件名。
pub fn app_name(entry: &LockEntry) -> Option<&'static str> {
    entry
        .exe_path
        .as_deref()
        .and_then(Path::file_name)
        .and_then(|file| file.to_str())
        .and_then(known_app)
        .or_else(|| known_app(&entry.name))
}

fn known_app(name: &str) -> Option<&'static str> {
    let lower = name.trim().to_ascii_lowercase();
    match lower.strip_suffix(".exe").unwrap_or(&lower) {
        "wps" | "et" | "wpp" | "wpspdf" | "wpsoffice" | "wps office" | "wps-office"
        | "wpscloudsvr" | "wpscenter" | "wpshost" | "wpshelper" | "wpsrenderer" | "wpscloud"
        | "wpsplugin" | "wpsmain" | "wpswriter" => Some("WPS"),
        "winword" => Some("Word"),
        "excel" => Some("Excel"),
        "powerpnt" => Some("PowerPoint"),
        "onenote" => Some("OneNote"),
        "visio" => Some("Visio"),
        "msaccess" => Some("Access"),
        "soffice" | "soffice.bin" | "libreoffice" | "swriter" | "scalc" | "simpress" | "sdraw"
        | "smath" | "sbase" => Some("LibreOffice"),
        "notepad" | "记事本" => Some("记事本"),
        "notepad++" => Some("Notepad++"),
        "notepad3" => Some("Notepad3"),
        "wordpad" => Some("写字板"),
        // /proc/<pid>/comm 可能只保留进程名的前 15 个字节。
        "deepin-editor" | "dde-text-editor" | "gnome-text-editor" | "gnome-text-edit"
        | "文本编辑器" => Some("文本编辑器"),
        "gedit" => Some("gedit"),
        "kate" => Some("Kate"),
        "kwrite" => Some("KWrite"),
        "mousepad" => Some("Mousepad"),
        "leafpad" => Some("Leafpad"),
        "pluma" => Some("Pluma"),
        "xed" => Some("Xed"),
        "code" | "code-insiders" | "code - insiders" | "code-oss" => Some("VS Code"),
        "sublime_text" => Some("Sublime Text"),
        "gvim" | "vim" | "vim.basic" | "vim.tiny" | "vim.gtk3" | "vi" => Some("Vim"),
        "nvim" => Some("Neovim"),
        "nano" => Some("nano"),
        _ => None,
    }
}

/// 只展示实际扫描到的文档名，不从锁文件反推路径。
pub fn document_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with('~') || name.starts_with(".~") {
        return None;
    }
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "doc" | "docx" | "docm" | "wps" | "wpt" | "rtf" | "odt" | "xls" | "xlsx" | "xlsm"
        | "xlsb" | "et" | "ett" | "ods" | "csv" | "ppt" | "pptx" | "pptm" | "dps" | "dpt"
        | "odp" | "pdf" | "vsd" | "vsdx" | "one" | "accdb" | "mdb" | "txt" | "text" | "md"
        | "markdown" | "log" | "ini" | "conf" | "cfg" | "json" | "xml" | "yaml" | "yml"
        | "toml" | "tsv" => Some(name),
        _ => None,
    }
}

fn shows_document(title: &str, paths: &[PathBuf]) -> bool {
    let title = title.trim().trim_start_matches('*').trim_start();
    paths.iter().any(|path| {
        let Some(name) = document_name(path) else {
            return false;
        };
        title
            .strip_prefix(name)
            .or_else(|| title.strip_prefix(path.to_str()?))
            .is_some_and(|suffix| {
                let suffix = suffix.trim_start_matches('*');
                suffix.is_empty() || [" - ", " — ", " – "].iter().any(|s| suffix.starts_with(s))
            })
    })
}

// 仅切换窗口时允许使用唯一窗口兜底，或在多个窗口中按标题筛选。
pub(crate) fn select_window<T: Copy>(windows: &[(T, String)], paths: &[PathBuf]) -> Option<T> {
    if let [(window, _)] = windows {
        return Some(*window);
    }
    let mut matches = windows
        .iter()
        .filter(|(_, title)| shows_document(title, paths));
    let (window, _) = matches.next()?;
    matches.next().is_none().then_some(*window)
}

// 用户确认关闭整个窗口后仍需核对标题。无法从标题判断标签页数量或文档是否已保存。
pub(crate) fn window_for_close<T: Copy>(
    windows: &[(T, String)],
    paths: &[PathBuf],
) -> Result<T, UnholdError> {
    if let [(window, title)] = windows
        && shows_document(title, paths)
    {
        return Ok(*window);
    }
    Err(UnholdError::NotFound(
        "无法确认唯一的文档窗口，请切换到编辑器手动处理".into(),
    ))
}

/// 只激活已有窗口。无法确认窗口时由用户自行切换，不重新打开文件。
pub fn focus_window(entry: &LockEntry) -> Result<(), UnholdError> {
    if app_name(entry).is_none() || entry.started_at.is_none() || entry.is_system_critical {
        return Err(UnholdError::NotFound("无法核实编辑器进程".into()));
    }
    #[cfg(target_os = "linux")]
    use crate::linux::release;
    #[cfg(windows)]
    use crate::windows::release;
    release::focus_office_window(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_executable_names_are_classified() {
        for name in ["WPS.EXE", "et", "wpp.exe", "wpspdf", "wpscloudsvr.exe"] {
            assert_eq!(known_app(name), Some("WPS"));
        }
        for name in [
            "get",
            "network",
            "my-wps",
            "wps.exe.bak",
            "write",
            "notepad-helper",
            "encoder",
        ] {
            assert_eq!(known_app(name), None);
        }
    }

    #[test]
    fn text_window_matches_filename_or_full_path_without_guessing() {
        let paths = [PathBuf::from("/usb/笔记.TXT")];
        let mut windows = vec![
            (1, "*笔记.TXT - 记事本".into()),
            (2, "/other/笔记.TXT - Notepad++".into()),
        ];
        assert_eq!(select_window(&windows, &paths), Some(1));
        windows[0].1 = "*/usb/笔记.TXT - Notepad++".into();
        assert_eq!(select_window(&windows, &paths), Some(1));
        windows[1].1 = "笔记.TXT - 记事本".into();
        assert_eq!(select_window(&windows, &paths), None);
    }

    #[test]
    fn closing_needs_a_single_window_showing_a_scanned_document() {
        let paths = [PathBuf::from("/disk/笔记.txt")];
        let target = (1, "*笔记.txt - 记事本".to_string());
        let other = (2, "其他.txt - 记事本".to_string());
        assert_eq!(
            window_for_close(std::slice::from_ref(&target), &paths).unwrap(),
            1
        );
        assert!(window_for_close(std::slice::from_ref(&other), &paths).is_err());
        assert!(window_for_close(&[target, other], &paths).is_err());
        assert!(window_for_close::<u32>(&[], &paths).is_err());
        assert!(window_for_close(&[(3, "WPS Office".into())], &[]).is_err());
    }

    #[test]
    fn window_selection_ignores_temp_files_and_ambiguous_or_partial_titles() {
        let paths = [
            PathBuf::from("/disk/~$草稿.docx"),
            PathBuf::from("/disk/.~lock.记录.odt#"),
            PathBuf::from("/disk/报告.docx"),
        ];
        assert!(document_name(&paths[0]).is_none());
        assert!(document_name(&paths[1]).is_none());
        let mut windows = vec![
            (1, "报告.docx.bak - WPS".into()),
            (2, "~$草稿.docx - WPS".into()),
        ];
        assert_eq!(select_window(&windows, &paths), None);
        windows.push((3, "*报告.docx - WPS Office".into()));
        assert_eq!(select_window(&windows, &paths), Some(3));
        windows.push((4, "报告.docx — WPS".into()));
        assert_eq!(select_window(&windows, &paths), None);
        assert_eq!(select_window(&[(5, "WPS Office".into())], &[]), Some(5));
        assert_eq!(select_window::<u32>(&[], &paths), None);
    }
}
