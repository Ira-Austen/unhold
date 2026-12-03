use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 绿色便携配置：优先保存在可执行文件同目录 `unhold.json`（若只读则自动回落至用户配置目录）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub dark_mode: bool,
    pub auto_refresh: bool,
    pub probe_ms: u64,
    /// 手动启动时自动请求以管理员权限运行（Windows 弹 UAC，Linux/UOS/麒麟 弹 pkexec 密码框）
    pub start_as_admin: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            dark_mode: false,
            auto_refresh: true,
            probe_ms: 500,
            start_as_admin: false,
        }
    }
}

impl AppSettings {
    pub fn load() -> Self {
        for path in candidate_paths() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(mut parsed) = serde_json::from_str::<Self>(&raw) {
                    parsed.probe_ms = parsed.probe_ms.clamp(200, 3000);
                    return parsed;
                }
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
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("unhold.json"));
        }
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
