//! 跨平台系统集成：权限检测、开机自启（免管理员/免 root）、管理员模式重启提权
//! - Windows: TokenElevation + HKCU\...\Run + ShellExecuteW("runas")
//! - Linux (统信 UOS / 银河麒麟 / 主流桌面): geteuid() + ~/.config/autostart + pkexec env DISPLAY/XAUTHORITY

/// 检测当前进程是否已具备管理员 / root 权限（Linux 下也识别通过 setcap 授予的免密扫描与释放能力）
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_elevated()
    }
    #[cfg(target_os = "linux")]
    {
        let is_root = unsafe { libc::geteuid() == 0 };
        is_root || linux_impl::has_scan_capabilities()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Linux 专属：当前是否正通过文件能力 (setcap) 免密具备系统级扫描与释放权限（无需以 root 运行）
pub fn has_persistent_caps() -> bool {
    #[cfg(target_os = "linux")]
    {
        let is_root = unsafe { libc::geteuid() == 0 };
        !is_root && linux_impl::has_scan_capabilities()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Linux 专属：系统是否支持通过 `pkexec setcap` 一次性授予持久免密权限
pub fn supports_persistent_grant() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_impl::find_pkexec().is_some() && linux_impl::find_setcap().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Linux 专属：通过一次 pkexec 密码授权为当前程序写入最小内核能力 (cap_dac_read_search, cap_sys_ptrace, cap_kill)，
/// 随后以普通桌面用户身份平滑重启，之后每次启动与开机自启均免输密码且保留完整原生托盘
pub fn grant_persistent_caps_and_relaunch() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::grant_persistent_caps_and_relaunch()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("当前平台不支持免密能力授权".into())
    }
}

/// 检查开机自启是否已启用
pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_autostart_enabled()
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::is_autostart_enabled()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// 开启或关闭开机自启（默认静默启动至托盘 `--minimized`，无需管理员/root 权限）
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_impl::set_autostart(enabled)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::set_autostart(enabled)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = enabled;
        Err("当前平台暂不支持开机自启配置".into())
    }
}

/// 请求以管理员权限重新启动主程序
/// - Windows: 弹出 UAC 确认框；用户点击“是”返回 Ok(())，取消返回 Err
/// - Linux (UOS / 银河麒麟等): 通过 `pkexec env DISPLAY=... XAUTHORITY=...` 弹出系统密码框输入开机密码提权
pub fn relaunch_as_admin(minimized: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_impl::relaunch_as_admin(minimized)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::relaunch_as_admin(minimized)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = minimized;
        Err("当前平台暂不支持管理员模式重启".into())
    }
}

/// 判断当前平台是否支持图形化提权启动
pub fn supports_admin_relaunch() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::find_pkexec().is_some()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// 读取操作系统当前是否处于深色主题（用于「跟随系统」模式）
pub fn is_system_dark_mode() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_system_dark_mode()
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::is_system_dark_mode()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
        REG_OPEN_CREATE_OPTIONS, REG_SZ, REG_VALUE_TYPE,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE_NAME: &str = "unhold";

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }

    pub fn is_autostart_enabled() -> bool {
        let subkey = wide(RUN_SUBKEY);
        let name = wide(VALUE_NAME);
        let mut hkey = HKEY::default();
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                KEY_QUERY_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let mut size = 0u32;
            let status = RegQueryValueExW(
                hkey,
                PCWSTR(name.as_ptr()),
                None,
                None,
                None,
                Some(&mut size),
            );
            let _ = RegCloseKey(hkey);
            status == ERROR_SUCCESS && size > 0
        }
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let subkey = wide(RUN_SUBKEY);
        let name = wide(VALUE_NAME);
        let mut hkey = HKEY::default();

        unsafe {
            let open_err = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPEN_CREATE_OPTIONS(0),
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            );
            if open_err != ERROR_SUCCESS {
                return Err(format!("打开注册表启动项失败 (错误码 {})", open_err.0));
            }

            let res = if enabled {
                let exe = std::env::current_exe()
                    .map_err(|e| format!("获取程序路径失败: {e}"))?;
                let cmd = format!("\"{}\" --minimized", exe.display());
                let cmd_wide = wide(cmd);
                let bytes = std::slice::from_raw_parts(
                    cmd_wide.as_ptr() as *const u8,
                    cmd_wide.len() * std::mem::size_of::<u16>(),
                );
                let err = RegSetValueExW(
                    hkey,
                    PCWSTR(name.as_ptr()),
                    None,
                    REG_SZ,
                    Some(bytes),
                );
                if err == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(format!("写入开机自启项失败 (错误码 {})", err.0))
                }
            } else {
                let err = RegDeleteValueW(hkey, PCWSTR(name.as_ptr()));
                if err == ERROR_SUCCESS || err == ERROR_FILE_NOT_FOUND {
                    Ok(())
                } else {
                    Err(format!("移除开机自启项失败 (错误码 {})", err.0))
                }
            };

            let _ = RegCloseKey(hkey);
            res
        }
    }

    pub fn relaunch_as_admin(minimized: bool) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let verb = wide("runas");
        let file = wide(&exe);
        let params_str = if minimized {
            "--elevated-relaunch --minimized"
        } else {
            "--elevated-relaunch"
        };
        let params = wide(params_str);

        let ret = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR(params.as_ptr()),
                PCWSTR::null(),
                if minimized { SW_HIDE } else { SW_SHOWNORMAL },
            )
        };

        // ShellExecuteW 返回值 > 32 代表用户同意 UAC 且新进程已拉起
        if (ret.0 as isize) > 32 {
            Ok(())
        } else {
            Err("已取消管理员授权".into())
        }
    }

    /// 读取 Windows 10/11 注册表 `AppsUseLightTheme`（0 = 深色，1 = 浅色；Win7 无此键返回浅色）
    pub fn is_system_dark_mode() -> bool {
        let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let name = wide("AppsUseLightTheme");
        let mut hkey = HKEY::default();
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                KEY_QUERY_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let mut val: u32 = 1;
            let mut size = std::mem::size_of::<u32>() as u32;
            let mut ty = REG_VALUE_TYPE::default();
            let status = RegQueryValueExW(
                hkey,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut ty),
                Some((&mut val as *mut u32).cast()),
                Some(&mut size),
            );
            let _ = RegCloseKey(hkey);
            status == ERROR_SUCCESS && ty == REG_DWORD && val == 0
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn autostart_file_path() -> Option<PathBuf> {
        let cfg_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(cfg_dir.join("autostart").join("unhold.desktop"))
    }

    fn resolve_launcher_path() -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法定位当前程序: {e}"))?;
        // 便携目录结构 `<app>/bin/unhold` 时优先指向 `<app>/run.sh`
        if let Some(bin_dir) = exe.parent() {
            if let Some(app_dir) = bin_dir.parent() {
                let run_sh = app_dir.join("run.sh");
                if run_sh.exists() {
                    return Ok(run_sh);
                }
            }
        }
        Ok(exe)
    }

    pub fn find_pkexec() -> Option<&'static str> {
        ["/usr/bin/pkexec", "/bin/pkexec"]
            .into_iter()
            .find(|p| Path::new(p).exists())
    }

    pub fn find_setcap() -> Option<&'static str> {
        ["/sbin/setcap", "/usr/sbin/setcap", "/bin/setcap", "/usr/bin/setcap"]
            .into_iter()
            .find(|p| Path::new(p).exists())
    }

    /// 检查 /proc/self/status 的 CapEff 位图，判断是否已具备
    /// CAP_DAC_READ_SEARCH (2) | CAP_KILL (5) | CAP_SYS_PTRACE (19)
    pub fn has_scan_capabilities() -> bool {
        const REQUIRED_MASK: u64 = (1u64 << 2) | (1u64 << 5) | (1u64 << 19);
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                if let Ok(mask) = u64::from_str_radix(hex.trim(), 16) {
                    return (mask & REQUIRED_MASK) == REQUIRED_MASK;
                }
            }
        }
        false
    }

    /// 一次性调用 `pkexec setcap` 赋予最小必需内核能力，成功后以当前普通用户身份平滑重启生效
    pub fn grant_persistent_caps_and_relaunch() -> Result<(), String> {
        let pkexec = find_pkexec().ok_or_else(|| "系统未安装 pkexec，无法请求授权".to_string())?;
        let setcap = find_setcap().ok_or_else(|| {
            "系统未安装 setcap 工具（libcap2-bin），请使用临时提权重启".to_string()
        })?;
        let raw_exe =
            std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);

        let output = Command::new(pkexec)
            .arg(setcap)
            .arg("cap_dac_read_search,cap_sys_ptrace,cap_kill=ep")
            .arg(&exe)
            .output()
            .map_err(|e| format!("调用 pkexec setcap 失败: {e}"))?;

        if !output.status.success() {
            let code = output.status.code().unwrap_or(-1);
            if code == 126 || code == 127 {
                return Err("已取消管理员授权".into());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("Operation not supported")
                || stderr.contains("EOPNOTSUPP")
                || stderr.contains("not supported")
            {
                return Err(
                    "当前所在文件系统不支持免密授权（如 FAT32/NTFS U 盘），请将程序复制到本地 Linux 目录（如 ~/unhold）后再试"
                        .into(),
                );
            }
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("授予免密权限失败（退出码 {code}）")
            } else {
                format!("授予免密权限失败：{detail}")
            });
        }

        // 文件能力在下次 exec 时生效：直接以当前普通桌面用户重启自身（保留完整 SNI 托盘与主题）
        let old_sock = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("unhold.sock");

        let mut cmd = Command::new(&exe);
        cmd.arg("--elevated-relaunch")
            .env("SLINT_BACKEND", "winit-software")
            .env("UNHOLD_REPLACE_SOCK", &old_sock);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("免密授权已写入，但自动重启失败，请手动重新打开程序: {e}"))
    }

    pub fn is_autostart_enabled() -> bool {
        autostart_file_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let path = autostart_file_path().ok_or_else(|| "无法确定用户配置目录".to_string())?;
        if !enabled {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| format!("删除自启配置失败: {e}"))?;
            }
            return Ok(());
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建 autostart 目录失败: {e}"))?;
        }
        let launcher = resolve_launcher_path()?;
        let desktop = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=unhold\n\
             Comment=外置存储安全弹出与文件解锁\n\
             Exec=\"{}\" --minimized\n\
             Icon=drive-removable-media\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n",
            launcher.display()
        );
        std::fs::write(&path, desktop).map_err(|e| format!("写入开机自启文件失败: {e}"))
    }

    /// 通过 pkexec 弹出国产桌面（UOS / 银河麒麟）图形密码框，显式透传 DISPLAY/XAUTHORITY/WAYLAND_DISPLAY
    pub fn relaunch_as_admin(minimized: bool) -> Result<(), String> {
        let pkexec = find_pkexec().ok_or_else(|| {
            "系统未安装 pkexec，无法以管理员权限启动".to_string()
        })?;
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;

        let mut env_pairs: Vec<String> = vec!["SLINT_BACKEND=winit-software".into()];
        for key in [
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "LANG",
            "LC_ALL",
        ] {
            if let Ok(val) = std::env::var(key) {
                if !val.is_empty() {
                    env_pairs.push(format!("{key}={val}"));
                }
            }
        }

        // 部分 UOS / 麒麟会话未显式导出 XAUTHORITY，兜底传入当前用户的 ~/.Xauthority
        if std::env::var_os("XAUTHORITY").is_none() {
            if let Some(home) = std::env::var_os("HOME") {
                let xauth = PathBuf::from(home).join(".Xauthority");
                if xauth.exists() {
                    env_pairs.push(format!("XAUTHORITY={}", xauth.display()));
                }
            }
        }

        // 将当前实例的 IPC Socket 路径透传给提权后的新进程，待新进程成功启动后再通知旧实例退出
        let old_sock = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("unhold.sock");
        env_pairs.push(format!("UNHOLD_REPLACE_SOCK={}", old_sock.display()));

        let mut cmd = Command::new(pkexec);
        cmd.arg("env");
        for kv in &env_pairs {
            cmd.arg(kv);
        }
        cmd.arg(&exe);
        cmd.arg("--elevated-relaunch");
        if minimized {
            cmd.arg("--minimized");
        }

        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("调用 pkexec 提权失败: {e}"))
    }

    /// 通过 XDG Desktop Portal 读取桌面深色偏好（1 = prefer-dark），失败时回退检查 GTK_THEME
    pub fn is_system_dark_mode() -> bool {
        if let Ok(conn) = zbus::blocking::Connection::session() {
            if let Ok(reply) = conn.call_method(
                Some("org.freedesktop.portal.Desktop"),
                "/org/freedesktop/portal/desktop",
                Some("org.freedesktop.portal.Settings"),
                "Read",
                &("org.freedesktop.appearance", "color-scheme"),
            ) {
                if let Ok(outer) = reply.body().deserialize::<zbus::zvariant::OwnedValue>() {
                    let value: &zbus::zvariant::Value<'_> = &outer;
                    let inner = match value {
                        zbus::zvariant::Value::Value(b) => b.as_ref(),
                        other => other,
                    };
                    if let Ok(scheme) = u32::try_from(inner) {
                        return scheme == 1;
                    }
                }
            }
        }
        std::env::var("GTK_THEME")
            .map(|v| v.to_ascii_lowercase().contains("dark"))
            .unwrap_or(false)
    }
}
