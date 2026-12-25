//! 跨平台系统集成：权限检测、开机自启（免管理员/免 root）、管理员模式重启提权
//! - Windows: TokenElevation + HKCU\...\Run + ShellExecuteW("runas")
//! - Linux (统信 UOS / 银河麒麟 / 主流桌面): geteuid() + ~/.config/autostart + pkexec env DISPLAY/XAUTHORITY

/// 仅在用户请求时检查文件，避免在自动刷新期间访问每个进程的程序目录。
pub fn open_process_location(path: &std::path::Path) -> Result<(), String> {
    if !path.is_absolute() || !path.is_file() {
        return Err("程序文件已移除或无法访问，请重新扫描".into());
    }
    #[cfg(windows)]
    {
        windows_impl::show_file(path)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::show_file(path)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err("当前平台不支持打开程序位置".into())
    }
}

/// 打开占用目标所在位置：文件则在父目录中定位选中，目录则直接打开该目录。
pub fn open_path_location(path: &std::path::Path) -> Result<(), String> {
    if !path.is_absolute() || !path.exists() {
        return Err("目标路径已不存在或无法访问".into());
    }
    if path.is_file() {
        #[cfg(windows)]
        {
            return windows_impl::show_file(path);
        }
        #[cfg(target_os = "linux")]
        {
            return linux_impl::show_file(path);
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            return Err("当前平台不支持打开文件位置".into());
        }
    }
    #[cfg(windows)]
    {
        windows_impl::open_directory(path)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::open_directory(path)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err("当前平台不支持打开目录".into())
    }
}

pub fn supports_file_properties() -> bool {
    cfg!(windows)
}

/// 打开系统文件属性对话框（目前仅 Windows 支持）
pub fn show_file_properties(path: &std::path::Path) -> Result<(), String> {
    if !path.is_absolute() || !path.exists() {
        return Err("目标文件已移除或无法访问".into());
    }
    #[cfg(windows)]
    {
        windows_impl::show_properties(path)
    }
    #[cfg(not(windows))]
    {
        Err("当前平台暂不支持打开系统文件属性".into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum ContextMenuState {
    Disabled,
    EnabledCurrent,
    EnabledStale,
}

pub fn supports_context_menu() -> bool {
    cfg!(windows)
}

pub fn context_menu_state() -> ContextMenuState {
    #[cfg(windows)]
    {
        windows_impl::context_menu_state()
    }
    #[cfg(not(windows))]
    {
        ContextMenuState::Disabled
    }
}

pub fn set_context_menu(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_impl::set_context_menu(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("当前平台暂不支持资源管理器右键菜单集成".into())
    }
}

/// 检测当前进程是否已具备管理员 / root 权限
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_elevated()
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// 返回托盘宿主可用的图标目录，并自动准备好用户级图标与 `unhold.desktop`。
/// 提权运行时优先复用原普通用户透传的图标目录；不可用时由托盘直接提供透明位图。
#[cfg(target_os = "linux")]
pub fn ensure_linux_desktop_icon() -> Option<String> {
    if is_elevated() {
        return std::env::var("UNHOLD_ICON_THEME_PATH")
            .ok()
            .filter(|path| !path.is_empty() && std::path::Path::new(path).is_dir());
    }
    let data_dir = linux_xdg_data_home()?;
    let launcher = std::env::current_exe().ok();
    ensure_desktop_icon_in_dir(&data_dir, launcher.as_deref())
}

/// 提权（pkexec / sudo）运行时定位原桌面会话的普通用户 UID，供连接用户态 D-Bus 会话总线使用。
#[cfg(target_os = "linux")]
pub fn linux_session_uid() -> Option<u32> {
    for key in ["UNHOLD_SESSION_UID", "PKEXEC_UID", "SUDO_UID"] {
        if let Ok(val) = std::env::var(key)
            && let Ok(uid) = val.trim().parse::<u32>()
            && uid > 0
        {
            return Some(uid);
        }
    }
    use std::os::unix::fs::MetadataExt;
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")?;
    let uid = std::fs::metadata(runtime_dir).ok()?.uid();
    (uid > 0).then_some(uid)
}

/// 返回可用于 `_KDE_NET_WM_DESKTOP_FILE` 的 `.desktop` 绝对路径（提权后优先使用透传的用户路径）。
#[cfg(target_os = "linux")]
pub fn linux_desktop_file_path() -> Option<String> {
    if let Ok(inherited) = std::env::var("UNHOLD_DESKTOP_FILE")
        && !inherited.is_empty()
        && std::path::Path::new(&inherited).is_file()
    {
        return Some(inherited);
    }
    if is_elevated() {
        return None;
    }
    let path = linux_xdg_data_home()?
        .join("applications")
        .join("unhold.desktop");
    path.is_file()
        .then(|| path.into_os_string().into_string().ok())
        .flatten()
}

#[cfg(target_os = "linux")]
fn linux_xdg_data_home() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".local").join("share"))
        })
}

#[cfg(any(target_os = "linux", test))]
const APP_ICON_SVG: &[u8] = include_bytes!("../../../assets/icon.svg");

#[cfg(any(target_os = "linux", test))]
pub(crate) fn render_app_icon(size: u32) -> resvg::tiny_skia::Pixmap {
    use resvg::{tiny_skia, usvg};
    static ICON: std::sync::LazyLock<usvg::Tree> = std::sync::LazyLock::new(|| {
        usvg::Tree::from_data(APP_ICON_SVG, &usvg::Options::default())
            .expect("内嵌的 assets/icon.svg 无效")
    });
    let scale = size as f32 / ICON.size().width();
    let mut image = tiny_skia::Pixmap::new(size, size).expect("图标尺寸无效");
    resvg::render(
        &ICON,
        tiny_skia::Transform::from_scale(scale, scale),
        &mut image.as_mut(),
    );
    image
}

#[cfg(any(target_os = "linux", test))]
fn write_file_if_changed(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    if let Ok(existing) = std::fs::read(path)
        && existing == content
    {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)
}

#[cfg(any(target_os = "linux", test))]
fn patch_existing_desktop_entry(
    existing: &str,
    icon_abs_path: &str,
    launcher: Option<&std::path::Path>,
) -> Option<String> {
    if !existing.contains("[Desktop Entry]") {
        return None;
    }
    let is_auto_hidden = existing
        .lines()
        .any(|line| line.trim() == "NoDisplay=true");
    let mut has_wm_class = false;
    let mut has_icon = false;
    let mut changed = false;
    let mut lines: Vec<String> = Vec::new();

    for line in existing.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("StartupWMClass=") {
            has_wm_class = true;
            if trimmed != "StartupWMClass=unhold" {
                lines.push("StartupWMClass=unhold".into());
                changed = true;
            } else {
                lines.push(line.into());
            }
        } else if let Some(val) = trimmed.strip_prefix("Icon=") {
            has_icon = true;
            // 若旧条目只写了主题名 `Icon=unhold` 或图标文件已失效，改为绝对 PNG 路径：
            // 银河麒麟 Qt5 `QIcon::fromTheme(absPath)` 与 `XdgDesktopFile::icon()` 都会直接读盘，
            // 彻底绕过运行中 `ukui-panel` 未刷新的图标主题内存缓存。
            let trimmed_val = val.trim();
            let needs_abs_icon = trimmed_val == "unhold"
                || trimmed_val.ends_with("/unhold.svg")
                || (trimmed_val.starts_with('/') && !std::path::Path::new(trimmed_val).is_file());
            if needs_abs_icon && trimmed_val != icon_abs_path {
                lines.push(format!("Icon={icon_abs_path}"));
                changed = true;
            } else {
                lines.push(line.into());
            }
        } else if is_auto_hidden
            && trimmed.starts_with("Exec=")
            && let Some(exe) = launcher
        {
            let desired = format!("Exec=\"{}\"", exe.display());
            if trimmed != desired {
                lines.push(desired);
                changed = true;
            } else {
                lines.push(line.into());
            }
        } else {
            lines.push(line.into());
        }
    }

    if !has_icon {
        lines.push(format!("Icon={icon_abs_path}"));
        changed = true;
    }
    if !has_wm_class {
        lines.push("StartupWMClass=unhold".into());
        changed = true;
    }
    if !changed {
        return None;
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Some(out)
}

#[cfg(any(target_os = "linux", test))]
fn format_portable_desktop_entry(launcher: &std::path::Path, icon_abs_path: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=unhold (松手)\n\
         GenericName=外置存储安全弹出与文件解锁\n\
         Comment=外置存储安全弹出与文件解锁\n\
         Exec=\"{}\"\n\
         Icon={icon_abs_path}\n\
         Terminal=false\n\
         Categories=System;Utility;\n\
         StartupWMClass=unhold\n\
         StartupNotify=false\n\
         NoDisplay=true\n",
        launcher.display()
    )
}

#[cfg(any(target_os = "linux", test))]
fn ensure_desktop_icon_in_dir(
    data_dir: &std::path::Path,
    launcher: Option<&std::path::Path>,
) -> Option<String> {
    let icons = data_dir.join("icons");
    let _ = write_file_if_changed(
        &icons.join("hicolor/scalable/apps/unhold.svg"),
        APP_ICON_SVG,
    );
    let _ = write_file_if_changed(&icons.join("unhold.svg"), APP_ICON_SVG);

    // 写入多尺寸 PNG：UKUI 3.0/3.1 的 StatusNotifierButton 与 UKUI 4.x 的 QIcon::fromTheme
    // 在主题缓存未刷新时会直接查找 IconThemePath 根目录与 hicolor/<size>/apps/ 下的 PNG。
    let png64 = render_app_icon(64).encode_png().ok()?;
    let png128 = render_app_icon(128).encode_png().ok()?;
    write_file_if_changed(&icons.join("hicolor/64x64/apps/unhold.png"), &png64).ok()?;
    let icon_128_path = icons.join("hicolor/128x128/apps/unhold.png");
    write_file_if_changed(&icon_128_path, &png128).ok()?;
    let _ = write_file_if_changed(&icons.join("unhold.png"), &png128);

    // 自动确保 `~/.local/share/applications/unhold.desktop` 存在且指向绝对 PNG 图标与 StartupWMClass=unhold：
    // 银河麒麟 Wayland（kylin-wlcom / ukui-kwin）与 UKUI 3.1/4.x（ukui-search AppDBManager）
    // 依赖该 .desktop 文件将运行窗口匹配到品牌图标；便携解压直接运行时若缺失则显示系统默认图标。
    let desktop_file = data_dir.join("applications").join("unhold.desktop");
    let icon_abs = icon_128_path.to_string_lossy().into_owned();
    if let Ok(existing) = std::fs::read_to_string(&desktop_file) {
        if let Some(updated) = patch_existing_desktop_entry(&existing, &icon_abs, launcher) {
            let _ = std::fs::write(&desktop_file, updated);
        }
    } else if let Some(exe) = launcher {
        let content = format_portable_desktop_entry(exe, &icon_abs);
        let _ = write_file_if_changed(&desktop_file, content.as_bytes());
    }

    icons.into_os_string().into_string().ok()
}

#[cfg(any(target_os = "linux", test))]
fn format_autostart_desktop(launcher: &std::path::Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=unhold (松手)\n\
         Comment=外置存储安全弹出与文件解锁\n\
         Exec=\"{}\" --minimized\n\
         Icon=unhold\n\
         Terminal=false\n\
         StartupWMClass=unhold\n\
         X-GNOME-Autostart-enabled=true\n",
        launcher.display()
    )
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

/// 管理员模式重启失败分类（便于 UI 针对性展示弹窗引导或轻量提示）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaunchError {
    Cancelled(String),
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    DeveloperModeRequired {
        summary: String,
        detail: String,
    },
    Failed(String),
}

/// 进程托管/父进程诊断信息（用于解释为何进程在结束后自动重启）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessSupervisorInfo {
    pub systemd_unit: Option<String>,
    pub is_user_service: bool,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
}

pub fn inspect_process_supervisor(pid: u32, ppid: Option<u32>) -> ProcessSupervisorInfo {
    #[cfg(target_os = "linux")]
    {
        linux_impl::inspect_process_supervisor(pid, ppid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        ProcessSupervisorInfo {
            parent_pid: ppid.filter(|&p| p > 4),
            ..Default::default()
        }
    }
}

/// 请求以管理员权限重新启动主程序
/// - Windows: 弹出 UAC 确认框；用户点击“是”返回 Ok(())，取消返回 Err
/// - Linux (UOS / 银河麒麟等): 通过 `pkexec /usr/bin/env DISPLAY=... XAUTHORITY=...` 弹出系统密码框提权，
///   并等待捕获退出状态与输出（识别 UOS 未开启开发者模式、取消授权、缺少认证代理等错误）
pub fn relaunch_as_admin(minimized: bool, scan_path: Option<&str>) -> Result<(), RelaunchError> {
    #[cfg(windows)]
    {
        windows_impl::relaunch_as_admin(minimized, scan_path)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::relaunch_as_admin(minimized, scan_path)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (minimized, scan_path);
        Err(RelaunchError::Failed(
            "当前平台暂不支持管理员模式重启".into(),
        ))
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

/// 当前进程瞬时资源占用快照（仅在用户主动导出诊断报告时按需读取）
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessDiagnostics {
    pub rss_bytes: Option<u64>,
    pub handle_count: Option<u32>,
    pub thread_count: Option<u32>,
}

pub fn process_diagnostics() -> ProcessDiagnostics {
    #[cfg(windows)]
    {
        windows_impl::process_diagnostics()
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::process_diagnostics()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        ProcessDiagnostics::default()
    }
}

/// 将纯文本写入系统剪贴板（零额外第三方原生依赖）
pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_impl::copy_to_clipboard(text)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::copy_to_clipboard(text)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = text;
        Err("当前平台暂不支持写入剪贴板".into())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
        REG_OPEN_CREATE_OPTIONS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
        RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::UI::Shell::{
        SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
    use windows::core::PCWSTR;

    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE_NAME: &str = "unhold";
    const CONTEXT_MENU_LABEL: &str = "使用 unhold 查看占用";
    const CONTEXT_MENU_TARGETS: [(&str, &str); 3] = [
        (r"Software\Classes\*\shell\unhold", "%1"),
        (r"Software\Classes\Directory\shell\unhold", "%1"),
        (r"Software\Classes\Directory\Background\shell\unhold", "%V"),
    ];

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn open_directory(path: &std::path::Path) -> Result<(), String> {
        let verb = wide("open");
        let target = wide(path.components().collect::<std::path::PathBuf>());
        let ret = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (ret.0 as isize) > 32 {
            Ok(())
        } else {
            Err("无法打开资源管理器目录".into())
        }
    }

    pub fn show_properties(path: &std::path::Path) -> Result<(), String> {
        let verb = wide("properties");
        let target = wide(path.components().collect::<std::path::PathBuf>());
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_INVOKEIDLIST,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(target.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe { ShellExecuteExW(&mut info) }.map_err(|err| format!("无法打开文件属性，{err}"))
    }

    fn expected_context_command(exe: &std::path::Path, placeholder: &str) -> String {
        format!("\"{}\" --scan \"{placeholder}\"", exe.display())
    }

    fn read_reg_sz(subkey: &str, value_name: Option<&str>) -> Option<String> {
        let subkey_w = wide(subkey);
        let value_w = value_name.map(wide);
        let mut hkey = HKEY::default();
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                None,
                KEY_QUERY_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return None;
            }
            let name_ptr = value_w
                .as_ref()
                .map(|w| PCWSTR(w.as_ptr()))
                .unwrap_or(PCWSTR::null());
            let mut size = 0u32;
            let mut ty = REG_VALUE_TYPE::default();
            let status =
                RegQueryValueExW(hkey, name_ptr, None, Some(&mut ty), None, Some(&mut size));
            if status != ERROR_SUCCESS || ty != REG_SZ || size < 2 {
                let _ = RegCloseKey(hkey);
                return None;
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2)];
            let status = RegQueryValueExW(
                hkey,
                name_ptr,
                None,
                Some(&mut ty),
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            );
            let _ = RegCloseKey(hkey);
            if status != ERROR_SUCCESS {
                return None;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..len]))
        }
    }

    fn write_reg_sz(subkey: &str, value_name: Option<&str>, content: &str) -> Result<(), String> {
        let subkey_w = wide(subkey);
        let value_w = value_name.map(wide);
        let data_w = wide(content);
        let mut hkey = HKEY::default();
        unsafe {
            let open_err = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPEN_CREATE_OPTIONS(0),
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            );
            if open_err != ERROR_SUCCESS {
                return Err(format!("打开注册表键失败 (错误码 {})", open_err.0));
            }
            let name_ptr = value_w
                .as_ref()
                .map(|w| PCWSTR(w.as_ptr()))
                .unwrap_or(PCWSTR::null());
            let bytes = std::slice::from_raw_parts(
                data_w.as_ptr().cast::<u8>(),
                data_w.len() * std::mem::size_of::<u16>(),
            );
            let err = RegSetValueExW(hkey, name_ptr, None, REG_SZ, Some(bytes));
            let _ = RegCloseKey(hkey);
            if err == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("写入注册表失败 (错误码 {})", err.0))
            }
        }
    }

    pub fn context_menu_state() -> super::ContextMenuState {
        let cmd_key = format!(r"{}\command", CONTEXT_MENU_TARGETS[0].0);
        let Some(existing) = read_reg_sz(&cmd_key, None) else {
            return super::ContextMenuState::Disabled;
        };
        let Ok(exe) = std::env::current_exe() else {
            return super::ContextMenuState::EnabledStale;
        };
        let expected = expected_context_command(&exe, CONTEXT_MENU_TARGETS[0].1);
        if existing.eq_ignore_ascii_case(&expected) {
            super::ContextMenuState::EnabledCurrent
        } else {
            super::ContextMenuState::EnabledStale
        }
    }

    pub fn set_context_menu(enabled: bool) -> Result<(), String> {
        if !enabled {
            for (subkey, _) in CONTEXT_MENU_TARGETS {
                let subkey_w = wide(subkey);
                let err = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(subkey_w.as_ptr())) };
                if err != ERROR_SUCCESS && err != ERROR_FILE_NOT_FOUND {
                    return Err(format!("移除右键菜单失败 (错误码 {})", err.0));
                }
            }
            return Ok(());
        }

        let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
        let icon = format!("\"{}\",0", exe.display());
        for (subkey, placeholder) in CONTEXT_MENU_TARGETS {
            write_reg_sz(subkey, None, CONTEXT_MENU_LABEL)?;
            write_reg_sz(subkey, Some("Icon"), &icon)?;
            let cmd_key = format!(r"{subkey}\command");
            write_reg_sz(&cmd_key, None, &expected_context_command(&exe, placeholder))?;
        }
        Ok(())
    }

    pub fn show_file(path: &std::path::Path) -> Result<(), String> {
        use windows::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
        };
        use windows::Win32::UI::Shell::{SHOpenFolderAndSelectItems, SHParseDisplayName};

        // Shell 解析程序路径时要求使用 Windows 路径分隔符。
        let path = wide(path.components().collect::<std::path::PathBuf>());
        let mut item = std::ptr::null_mut();
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED)
                .ok()
                .map_err(|err| format!("无法初始化资源管理器，{err}"))?;
            // 传入完整的文件 PIDL 和空选择列表，让资源管理器在父目录中选中该文件。
            let result = SHParseDisplayName(PCWSTR(path.as_ptr()), None, &mut item, 0, None)
                .and_then(|()| SHOpenFolderAndSelectItems(item, None, 0));
            CoTaskMemFree(Some(item.cast()));
            CoUninitialize();
            result.map_err(|err| format!("资源管理器无法定位程序文件，{err}"))
        }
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
                let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
                let cmd = format!("\"{}\" --minimized", exe.display());
                let cmd_wide = wide(cmd);
                let bytes = std::slice::from_raw_parts(
                    cmd_wide.as_ptr() as *const u8,
                    cmd_wide.len() * std::mem::size_of::<u16>(),
                );
                let err = RegSetValueExW(hkey, PCWSTR(name.as_ptr()), None, REG_SZ, Some(bytes));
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

    pub fn relaunch_as_admin(
        minimized: bool,
        scan_path: Option<&str>,
    ) -> Result<(), super::RelaunchError> {
        let exe = std::env::current_exe()
            .map_err(|e| super::RelaunchError::Failed(format!("无法获取当前程序路径: {e}")))?;
        let verb = wide("runas");
        let file = wide(&exe);
        let mut params_str = String::from("--elevated-relaunch");
        if minimized {
            params_str.push_str(" --minimized");
        }
        if let Some(path) = scan_path
            && !path.is_empty()
        {
            params_str.push_str(" --scan ");
            params_str.push_str(&super::quote_windows_arg(path));
        }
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
            Err(super::RelaunchError::Cancelled("已取消管理员授权".into()))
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

    pub fn process_diagnostics() -> super::ProcessDiagnostics {
        use windows::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows::Win32::System::Threading::GetProcessHandleCount;

        unsafe {
            let proc = GetCurrentProcess();
            let mut mem = PROCESS_MEMORY_COUNTERS {
                cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                ..Default::default()
            };
            let rss_bytes = if K32GetProcessMemoryInfo(
                proc,
                &mut mem,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
            .as_bool()
            {
                Some(mem.WorkingSetSize as u64)
            } else {
                None
            };
            let mut handles = 0u32;
            let handle_count = if GetProcessHandleCount(proc, &mut handles).is_ok() {
                Some(handles)
            } else {
                None
            };
            super::ProcessDiagnostics {
                rss_bytes,
                handle_count,
                thread_count: None,
            }
        }
    }

    pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
        use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
        use windows::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

        const CF_UNICODETEXT: u32 = 13;
        let units = wide(text);
        let byte_len = units.len() * std::mem::size_of::<u16>();

        unsafe {
            OpenClipboard(None).map_err(|e| format!("无法打开剪贴板，{e}"))?;
            let result = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|e| format!("无法清空剪贴板，{e}"))?;
                let mem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, byte_len)
                    .map_err(|e| format!("分配剪贴板内存失败，{e}"))?;
                let ptr = GlobalLock(mem) as *mut u16;
                if ptr.is_null() {
                    let _ = GlobalFree(Some(mem));
                    return Err("锁定剪贴板内存失败".into());
                }
                std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
                let _ = GlobalUnlock(mem);
                if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(mem.0))).is_err() {
                    let _ = GlobalFree(Some(mem));
                    return Err("写入剪贴板失败".into());
                }
                Ok(())
            })();
            let _ = CloseClipboard();
            result
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub fn show_file(path: &Path) -> Result<(), String> {
        use std::os::unix::ffi::OsStrExt;

        let uri = super::file_uri(path.as_os_str().as_bytes());
        if let Ok(conn) = zbus::blocking::Connection::session()
            && conn
                .call_method(
                    Some("org.freedesktop.FileManager1"),
                    "/org/freedesktop/FileManager1",
                    Some("org.freedesktop.FileManager1"),
                    "ShowItems",
                    &(vec![uri], ""),
                )
                .is_ok()
        {
            return Ok(());
        }

        // 不支持选中文件的桌面只打开父目录，避免把程序本身交给默认处理器。
        let parent = path.parent().ok_or("无法确定程序所在目录")?;
        open_directory(parent)
    }

    pub fn open_directory(dir: &Path) -> Result<(), String> {
        let status = Command::new("xdg-open")
            .arg(dir)
            .status()
            .map_err(|err| format!("无法启动文件管理器，{err}"))?;
        if !status.success() {
            return Err("文件管理器无法打开目标目录".into());
        }
        Ok(())
    }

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
        super::ensure_linux_desktop_icon();
        let launcher = resolve_launcher_path()?;
        let desktop = super::format_autostart_desktop(&launcher);
        std::fs::write(&path, desktop).map_err(|e| format!("写入开机自启文件失败: {e}"))
    }

    fn find_env_bin() -> &'static str {
        ["/usr/bin/env", "/bin/env"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or("env")
    }

    /// 通过 pkexec 弹出国产桌面（UOS / 银河麒麟）图形密码框，显式透传 DISPLAY/XAUTHORITY/WAYLAND_DISPLAY
    pub fn relaunch_as_admin(
        minimized: bool,
        scan_path: Option<&str>,
    ) -> Result<(), super::RelaunchError> {
        use std::process::Stdio;

        let pkexec = find_pkexec().ok_or_else(|| {
            super::RelaunchError::Failed("系统未安装 pkexec，无法以管理员权限启动".into())
        })?;
        let exe = std::env::current_exe()
            .map_err(|e| super::RelaunchError::Failed(format!("无法获取当前程序路径: {e}")))?;

        // 提权前以原普通用户身份确保图标与 unhold.desktop 已就绪，并将路径与会话 UID 透传给提权子进程
        let user_icon_theme_path = super::ensure_linux_desktop_icon();
        let user_desktop_file = super::linux_desktop_file_path();
        let session_uid = unsafe { libc::geteuid() };

        let mut env_pairs: Vec<String> = vec!["SLINT_BACKEND=winit-software".into()];
        for key in [
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XDG_SESSION_TYPE",
            "XDG_CURRENT_DESKTOP",
            "XDG_SESSION_DESKTOP",
            "DESKTOP_SESSION",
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
        if let Some(icon_dir) = user_icon_theme_path {
            env_pairs.push(format!("UNHOLD_ICON_THEME_PATH={icon_dir}"));
        }
        if let Some(desktop) = user_desktop_file {
            env_pairs.push(format!("UNHOLD_DESKTOP_FILE={desktop}"));
        }
        if session_uid > 0 {
            env_pairs.push(format!("UNHOLD_SESSION_UID={session_uid}"));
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
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg(find_env_bin());
        for kv in &env_pairs {
            cmd.arg(kv);
        }
        cmd.arg(&exe);
        cmd.arg("--elevated-relaunch");
        if minimized {
            cmd.arg("--minimized");
        }
        if let Some(path) = scan_path
            && !path.is_empty()
        {
            cmd.arg("--scan").arg(path);
        }

        let child = cmd
            .spawn()
            .map_err(|e| super::RelaunchError::Failed(format!("调用 pkexec 提权失败: {e}")))?;

        let output = child
            .wait_with_output()
            .map_err(|e| super::RelaunchError::Failed(format!("等待 pkexec 结果失败: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        super::check_pkexec_output(output.status.code(), &stdout, &stderr)
    }

    pub fn inspect_process_supervisor(pid: u32, ppid: Option<u32>) -> super::ProcessSupervisorInfo {
        let mut info = super::ProcessSupervisorInfo {
            parent_pid: ppid.filter(|&p| p > 1),
            ..Default::default()
        };
        if let Ok(cgroup) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            && let Some((unit, is_user)) =
                unhold_core::linux_parsers::parse_proc_cgroup_service(&cgroup)
        {
            info.systemd_unit = Some(unit);
            info.is_user_service = is_user;
        }
        if let Some(parent) = info.parent_pid {
            let exe_name = std::fs::read_link(format!("/proc/{parent}/exe"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .filter(|s| !s.is_empty());
            let comm = std::fs::read_to_string(format!("/proc/{parent}/comm"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            info.parent_name = exe_name.or(comm);
        }
        info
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

    pub fn process_diagnostics() -> super::ProcessDiagnostics {
        let mut rss_bytes = None;
        let mut thread_count = None;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        rss_bytes = Some(kb.saturating_mul(1024));
                    }
                } else if let Some(rest) = line.strip_prefix("Threads:") {
                    thread_count = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u32>().ok());
                }
            }
        }
        let handle_count = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|rd| rd.count() as u32);
        super::ProcessDiagnostics {
            rss_bytes,
            handle_count,
            thread_count,
        }
    }

    pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::Stdio;

        let mut candidates: Vec<(&str, &[&str])> = Vec::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            candidates.push(("wl-copy", &[]));
        }
        candidates.push(("xclip", &["-selection", "clipboard"]));
        candidates.push(("xsel", &["--clipboard", "--input"]));

        for (bin, args) in candidates {
            let Ok(mut child) = Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                continue;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if child.wait().is_ok_and(|s| s.success()) {
                return Ok(());
            }
        }
        Err("未找到可用的剪贴板工具（wl-copy / xclip / xsel）".into())
    }
}

#[cfg(any(windows, test))]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(any(target_os = "linux", test))]
fn check_pkexec_output(code: Option<i32>, stdout: &str, stderr: &str) -> Result<(), RelaunchError> {
    use unhold_core::linux_parsers::{AuthorizationFailure, authorization_failure};
    let mut parts = Vec::new();
    let out = stdout.trim();
    let err = stderr.trim();
    if !err.is_empty() {
        parts.push(err);
    }
    if !out.is_empty() && out != err {
        parts.push(out);
    }
    let combined = parts.join("\n");
    let lower = combined.to_ascii_lowercase();

    if let Some(failure) = authorization_failure(code, &combined) {
        let detail = failure.message().to_owned();
        return Err(match failure {
            AuthorizationFailure::DeveloperMode => RelaunchError::DeveloperModeRequired {
                summary: "未获得 root 权限，请检查开发者模式".into(),
                detail,
            },
            AuthorizationFailure::Cancelled => RelaunchError::Cancelled(detail),
            _ => RelaunchError::Failed(detail),
        });
    }

    if lower.contains("cannot open display")
        || lower.contains("no protocol specified")
        || lower.contains("authorization required")
        || lower.contains("display")
            && (lower.contains("failed") || lower.contains("denied") || lower.contains("refused"))
    {
        return Err(RelaunchError::Failed(format!(
            "管理员窗口无法连接当前图形会话（X11/Wayland 授权受限）：{combined}"
        )));
    }

    if code == Some(0) {
        return Ok(());
    }
    let code_str = code.map(|c| c.to_string()).unwrap_or_else(|| "未知".into());
    Err(if combined.is_empty() {
        RelaunchError::Failed(format!("提权启动失败（状态码 {code_str}）"))
    } else {
        RelaunchError::Failed(format!("提权启动失败（状态码 {code_str}）：{combined}"))
    })
}

#[cfg(any(target_os = "linux", test))]
fn file_uri(path: &[u8]) -> String {
    use std::fmt::Write;

    let mut uri = String::from("file://");
    for &byte in path {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(byte as char);
        } else {
            write!(uri, "%{byte:02X}").unwrap();
        }
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_program_does_not_open_a_file_manager() {
        let missing = std::env::current_exe().unwrap().join("missing");
        assert!(open_process_location(&missing).is_err());
    }

    #[test]
    fn file_uri_escapes_special_characters_and_non_utf8_bytes() {
        assert_eq!(
            file_uri("/程序/a #%.bin".as_bytes()),
            "file:///%E7%A8%8B%E5%BA%8F/a%20%23%25.bin"
        );
        assert_eq!(file_uri(b"/usr/bin/a\xff"), "file:///usr/bin/a%FF");
    }

    #[test]
    fn windows_arg_quoting_preserves_trailing_backslashes_and_quotes() {
        assert_eq!(quote_windows_arg(r"E:\"), r#""E:\\""#);
        assert_eq!(
            quote_windows_arg(r"C:\My Docs\report.docx"),
            r#""C:\My Docs\report.docx""#
        );
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn classifies_uos_developer_mode_cancel_and_missing_polkit_agent() {
        let msg =
            "No root privileges. Please request root access in developer mode in Control Center.";
        for code in [0, 1, 127] {
            for (out, err) in [(msg, ""), ("", msg)] {
                assert!(matches!(
                    check_pkexec_output(Some(code), out, err),
                    Err(RelaunchError::DeveloperModeRequired { ref summary, ref detail })
                        if summary.contains("开发者模式") && detail.contains("控制中心")
                ));
            }
        }
        assert!(check_pkexec_output(Some(0), "", "").is_ok());
        assert!(matches!(
            check_pkexec_output(Some(127), "", "Not authorized"),
            Err(RelaunchError::Failed(msg)) if msg.contains("授权策略") && !msg.contains("Polkit Agent")
        ));

        let cancelled = check_pkexec_output(
            Some(126),
            "",
            "Error executing command as another user: Request dismissed",
        );
        assert!(matches!(cancelled, Err(RelaunchError::Cancelled(_))));

        let no_agent = check_pkexec_output(
            Some(127),
            "",
            "Error executing command as another user: Not authorized\nNo authentication agent found.",
        );
        assert!(matches!(
            no_agent,
            Err(RelaunchError::Failed(ref msg)) if msg.contains("Polkit Agent")
        ));
    }

    #[test]
    fn ensure_desktop_icon_installs_svg_and_png_and_manages_desktop_entry() {
        let dir = std::env::temp_dir().join(format!("unhold-icon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let launcher = std::path::Path::new("/opt/unhold/bin/unhold");

        // 1. 便携首次运行：unhold.desktop 不存在时应自动创建并指向绝对 PNG 图标
        let theme = ensure_desktop_icon_in_dir(&dir, Some(launcher)).unwrap();
        assert_eq!(std::path::Path::new(&theme), dir.join("icons"));
        let png64 = std::path::Path::new(&theme).join("hicolor/64x64/apps/unhold.png");
        let png128 = std::path::Path::new(&theme).join("hicolor/128x128/apps/unhold.png");
        let root_png = std::path::Path::new(&theme).join("unhold.png");
        assert_eq!(
            resvg::tiny_skia::Pixmap::load_png(&png64).unwrap(),
            render_app_icon(64)
        );
        assert_eq!(
            resvg::tiny_skia::Pixmap::load_png(&png128).unwrap(),
            render_app_icon(128)
        );
        assert_eq!(
            resvg::tiny_skia::Pixmap::load_png(&root_png).unwrap(),
            render_app_icon(128)
        );
        assert_eq!(
            std::fs::read(dir.join("icons/hicolor/scalable/apps/unhold.svg")).unwrap(),
            APP_ICON_SVG
        );
        assert_eq!(
            std::fs::read(dir.join("icons/unhold.svg")).unwrap(),
            APP_ICON_SVG
        );

        let desktop_path = dir.join("applications/unhold.desktop");
        let created = std::fs::read_to_string(&desktop_path).unwrap();
        assert!(created.contains("StartupWMClass=unhold\n"));
        assert!(created.contains(&format!("Icon={}\n", png128.display())));
        assert!(created.contains("NoDisplay=true\n"));
        assert!(created.contains("Exec=\"/opt/unhold/bin/unhold\"\n"));

        // 2. 已有旧版 install-user.sh 创建的条目：自动补齐 StartupWMClass 并把 Icon=unhold 升级为绝对 PNG 路径
        std::fs::write(
            &desktop_path,
            "[Desktop Entry]\nType=Application\nName=unhold\nExec=/opt/unhold/run.sh\nIcon=unhold\n",
        )
        .unwrap();
        ensure_desktop_icon_in_dir(&dir, Some(launcher)).unwrap();
        let updated = std::fs::read_to_string(&desktop_path).unwrap();
        assert!(updated.contains("StartupWMClass=unhold\n"));
        assert!(updated.contains(&format!("Icon={}\n", png128.display())));
        // 非自动隐藏的用户安装条目应保留原有 Exec 而不强加 NoDisplay
        assert!(updated.contains("Exec=/opt/unhold/run.sh\n"));
        assert!(!updated.contains("NoDisplay=true"));

        // 3. 幂等校验：再次调用不会重复追加 StartupWMClass
        ensure_desktop_icon_in_dir(&dir, Some(launcher)).unwrap();
        let updated_again = std::fs::read_to_string(&desktop_path).unwrap();
        assert_eq!(updated_again.matches("StartupWMClass=").count(), 1);
        assert_eq!(updated_again.matches("Icon=").count(), 1);

        // 4. 路径被占用时不应向宿主声明不可用的主题名。
        assert!(ensure_desktop_icon_in_dir(&desktop_path, Some(launcher)).is_none());

        let autostart = format_autostart_desktop(std::path::Path::new("/opt/unhold/run.sh"));
        assert!(autostart.contains("Icon=unhold\n"));
        assert!(autostart.contains("StartupWMClass=unhold\n"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
