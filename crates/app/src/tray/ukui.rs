use super::linux_impl::UnholdKsniTray;
use ksni::Tray;
use zbus::{blocking, zvariant::ObjectPath};

// ukui-panel 识别 /NO_DBUSMENU 后会把右键坐标交给应用，避免依赖面板的菜单导入器。
struct UkuiItem(UnholdKsniTray);

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl UkuiItem {
    fn activate(&mut self, x: i32, y: i32) {
        self.0.activate(x, y);
    }

    fn context_menu(&self, x: i32, y: i32) {
        self.0.show_menu(x, y);
    }

    fn secondary_activate(&mut self, x: i32, y: i32) {
        self.0.secondary_activate(x, y);
    }

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked("/NO_DBUSMENU")
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn id(&self) -> String {
        self.0.id()
    }

    #[zbus(property)]
    fn category(&self) -> String {
        self.0.category().to_string()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        self.0.status().to_string()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        self.0.title()
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        self.0.window_id()
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.0.icon_name()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> String {
        self.0.icon_theme_path()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.0.icon_pixmap()
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> String {
        self.0.overlay_icon_name()
    }

    #[zbus(property)]
    fn overlay_icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.0.overlay_icon_pixmap()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> String {
        self.0.attention_icon_name()
    }

    #[zbus(property)]
    fn attention_icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.0.attention_icon_pixmap()
    }

    #[zbus(property)]
    fn attention_movie_name(&self) -> String {
        self.0.attention_movie_name()
    }

    #[zbus(property)]
    fn tool_tip(&self) -> ksni::ToolTip {
        self.0.tool_tip()
    }
}

pub(super) fn register(tray: UnholdKsniTray) -> Result<(), Box<dyn std::error::Error>> {
    // ksni 从 1 开始计数，避免注册失败后回退时争用同一个名称。
    let name = format!("org.kde.StatusNotifierItem-{}-0", std::process::id());
    let connection = blocking::connection::Builder::session()?
        .name(name.as_str())?
        .serve_at("/StatusNotifierItem", UkuiItem(tray))?
        .build()?;
    let watcher = blocking::Proxy::new(
        &connection,
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.kde.StatusNotifierWatcher",
    )?;
    let owners = watcher.receive_owner_changed()?;
    let register = move || -> zbus::Result<()> {
        watcher.call("RegisterStatusNotifierItem", &(name.as_str(),))
    };
    register()?;
    // 面板重启后需要重新注册。代理在监听期间持有服务连接。
    std::thread::Builder::new()
        .name("unhold-tray-ukui".into())
        .spawn(move || {
            for _ in owners.flatten() {
                if let Err(err) = register() {
                    tracing::warn!("UKUI 托盘重新注册失败，{err}");
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{TrayCommand, TrayDevices};
    use std::sync::{Arc, mpsc};

    #[test]
    fn ukui_uses_local_menu_without_changing_left_click_or_losing_icons() {
        let (tx, rx) = mpsc::channel();
        let item = |path| {
            let tx = tx.clone();
            UkuiItem(UnholdKsniTray::new(
                TrayDevices::default(),
                Arc::new(move |cmd| tx.send(cmd).unwrap()),
                path,
            ))
        };
        let mut tray = item(Some("/data/icons".into()));
        assert_eq!(tray.menu().as_str(), "/NO_DBUSMENU");
        assert!(!tray.item_is_menu());
        tray.activate(10, 20);
        assert_eq!(rx.try_recv().unwrap(), TrayCommand::ShowMain);
        assert_eq!(tray.icon_name(), "unhold");
        assert_eq!(tray.icon_theme_path(), "/data/icons");

        let fallback = item(None);
        assert!(fallback.icon_name().is_empty());
        assert!(fallback.icon_theme_path().is_empty());
        let icons = fallback.icon_pixmap();
        assert_eq!(icons.len(), 3);
        for (icon, size) in icons.iter().zip([24, 32, 48]) {
            assert_eq!((icon.width, icon.height), (size, size));
            assert_eq!(icon.data, crate::tray::render_brand_icon_argb(size as u32));
        }
    }
}
