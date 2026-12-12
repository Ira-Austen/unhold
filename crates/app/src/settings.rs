use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 外观主题模式：跟随系统 / 浅色 / 深色
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn to_ui_index(self) -> i32 {
        match self {
            ThemeMode::System => 0,
            ThemeMode::Light => 1,
            ThemeMode::Dark => 2,
        }
    }

    pub fn from_ui_index(idx: i32) -> Self {
        match idx {
            1 => ThemeMode::Light,
            2 => ThemeMode::Dark,
            _ => ThemeMode::System,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            ThemeMode::System => "跟随系统",
            ThemeMode::Light => "浅色",
            ThemeMode::Dark => "深色",
        }
    }
}

/// 绿色便携配置：优先保存在可执行文件同目录 `unhold.json`（若只读则自动回落至用户配置目录）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    #[serde(default)]
    pub theme_mode: Option<ThemeMode>,
    /// 兼容旧版配置字段，加载后自动迁移为 `theme_mode`
    #[serde(skip_serializing)]
    pub dark_mode: Option<bool>,
    pub auto_refresh: bool,
    pub probe_ms: u64,
    /// 手动启动时自动请求以管理员权限运行（Windows 弹 UAC，Linux/UOS/麒麟 弹 pkexec 密码框）
    pub start_as_admin: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_mode: Some(ThemeMode::System),
            dark_mode: None,
            auto_refresh: true,
            probe_ms: 500,
            start_as_admin: false,
        }
    }
}

impl AppSettings {
    pub fn effective_theme_mode(&self) -> ThemeMode {
        if let Some(mode) = self.theme_mode {
            mode
        } else if let Some(dark) = self.dark_mode {
            if dark {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            }
        } else {
            ThemeMode::System
        }
    }

    pub fn set_theme_mode(&mut self, mode: ThemeMode) {
        self.theme_mode = Some(mode);
        self.dark_mode = None;
    }

    pub fn load() -> Self {
        for path in candidate_paths() {
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(mut parsed) = serde_json::from_str::<Self>(&raw)
            {
                parsed.probe_ms = parsed.probe_ms.clamp(200, 3000);
                if parsed.theme_mode.is_none() {
                    parsed.set_theme_mode(parsed.effective_theme_mode());
                }
                return parsed;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let Ok(json) = serde_json::to_string_pretty(self) else {
            return;
        };
        for path in candidate_paths() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&path, &json).is_ok() {
                return;
            }
        }
    }
}

fn candidate_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    // 1. 绿色便携优先：与主程序同目录
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        paths.push(dir.join("unhold.json"));
    }
    // 2. 回落至用户态配置目录（免管理员 / 免 root）
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        paths.push(PathBuf::from(appdata).join("unhold").join("config.json"));
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            paths.push(PathBuf::from(xdg).join("unhold").join("config.json"));
        } else if let Some(home) = std::env::var_os("HOME") {
            paths.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("unhold")
                    .join("config.json"),
            );
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_theme_roundtrip() {
        for (raw, expected) in [
            (r#"{"dark_mode":true}"#, ThemeMode::Dark),
            (r#"{"dark_mode":false}"#, ThemeMode::Light),
            (
                r#"{"dark_mode":true,"theme_mode":"light"}"#,
                ThemeMode::Light,
            ),
            (r#"{"theme_mode":"dark"}"#, ThemeMode::Dark),
            ("{}", ThemeMode::System),
        ] {
            let mut settings: AppSettings = serde_json::from_str(raw).unwrap();
            assert_eq!(settings.effective_theme_mode(), expected);
            settings.set_theme_mode(settings.effective_theme_mode());
            let saved = serde_json::to_string(&settings).unwrap();
            assert!(!saved.contains("dark_mode"));
            assert_eq!(
                serde_json::from_str::<AppSettings>(&saved)
                    .unwrap()
                    .effective_theme_mode(),
                expected
            );
        }
    }
}
