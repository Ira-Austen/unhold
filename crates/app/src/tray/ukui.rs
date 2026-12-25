use super::linux_impl::UnholdKsniTray;
use super::{TrayCommand, TrayDevice, escape_dbusmenu_label};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zbus::blocking;
use zbus::names::BusName;
use zbus::zvariant::{self, OwnedValue, Str, Type, Value};

const SNI_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const MENU_INTERFACE: &str = "com.canonical.dbusmenu";

#[derive(Clone)]
pub(super) struct UkuiHandle {
    connection: blocking::Connection,
    menu_state: Arc<Mutex<MenuState>>,
}

impl UkuiHandle {
    /// 设备列表更新后递增版本号并发射 `LayoutUpdated`，通知 ukui-panel 刷新原生托盘菜单。
    pub(super) fn notify_menu_updated(&self) {
        let rev = {
            let Ok(mut state) = self.menu_state.lock() else {
                return;
            };
            if !state.sync_rows() {
                return;
            }
            state.revision
        };
        let _ = self.connection.emit_signal(
            None::<BusName<'_>>,
            MENU_PATH,
            MENU_INTERFACE,
            "LayoutUpdated",
            &(rev, 0i32),
        );
    }
}

struct MenuItemEntry {
    id: i32,
    row: Option<TrayDevice>,
}

struct MenuState {
    tray: UnholdKsniTray,
    revision: u32,
    next_id: i32,
    fetched: bool,
    items: Vec<MenuItemEntry>,
}

impl MenuState {
    fn new(tray: UnholdKsniTray) -> Self {
        let mut state = Self {
            tray,
            revision: 1,
            next_id: 1,
            fetched: false,
            items: Vec::new(),
        };
        let rows = state.tray.rows();
        state.replace_rows(rows);
        state
    }

    fn replace_rows(&mut self, rows: Vec<Option<TrayDevice>>) {
        self.items.clear();
        for row in rows {
            let id = self.next_id;
            // 始终保持正数 ID（0 保留给根节点），避免极端长时间运行溢出。
            self.next_id = self.next_id.checked_add(1).filter(|&v| v > 0).unwrap_or(1);
            self.items.push(MenuItemEntry { id, row });
        }
    }

    /// 将当前设备与操作快照同步进菜单状态；仅在内容变化时递增 revision 并返回 true。
    fn sync_rows(&mut self) -> bool {
        let rows = self.tray.rows();
        let unchanged = self.items.len() == rows.len()
            && self
                .items
                .iter()
                .zip(rows.iter())
                .all(|(entry, row)| entry.row == *row);
        if unchanged {
            return false;
        }
        self.revision = self.revision.wrapping_add(1).max(1);
        self.replace_rows(rows);
        true
    }

    fn item_properties(
        row: &Option<TrayDevice>,
        property_filter: &[String],
    ) -> HashMap<Cow<'static, str>, OwnedValue> {
        let wants =
            |name: &str| property_filter.is_empty() || property_filter.iter().any(|p| p == name);
        let mut props = HashMap::new();
        match row {
            None => {
                if wants("type") {
                    props.insert("type".into(), Str::from_static("separator").into());
                }
                if wants("visible") {
                    props.insert("visible".into(), OwnedValue::from(true));
                }
            }
            Some(item) => {
                if wants("type") {
                    props.insert("type".into(), Str::from_static("standard").into());
                }
                if wants("label") {
                    props.insert(
                        "label".into(),
                        Str::from(escape_dbusmenu_label(&item.label)).into(),
                    );
                }
                if wants("enabled") {
                    props.insert("enabled".into(), OwnedValue::from(item.command.is_some()));
                }
                if wants("visible") {
                    props.insert("visible".into(), OwnedValue::from(true));
                }
            }
        }
        props
    }

    fn root_properties(property_filter: &[String]) -> HashMap<Cow<'static, str>, OwnedValue> {
        let mut props = HashMap::new();
        if property_filter.is_empty() || property_filter.iter().any(|p| p == "children-display") {
            props.insert(
                "children-display".into(),
                Str::from_static("submenu").into(),
            );
        }
        props
    }

    fn build_layout(
        &mut self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: &[String],
    ) -> Option<(u32, DbusMenuLayout)> {
        if parent_id == 0 {
            self.fetched = true;
            let include_children = recursion_depth != 0;
            let children = if include_children {
                self.items
                    .iter()
                    .map(|entry| {
                        Value::from(DbusMenuLayout {
                            id: entry.id,
                            properties: Self::item_properties(&entry.row, property_names),
                            children: Vec::new(),
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            return Some((
                self.revision,
                DbusMenuLayout {
                    id: 0,
                    properties: Self::root_properties(property_names),
                    children,
                },
            ));
        }

        let entry = self.items.iter().find(|entry| entry.id == parent_id)?;
        Some((
            self.revision,
            DbusMenuLayout {
                id: entry.id,
                properties: Self::item_properties(&entry.row, property_names),
                children: Vec::new(),
            },
        ))
    }

    fn group_properties(
        &self,
        ids: &[i32],
        property_names: &[String],
    ) -> Vec<(i32, HashMap<Cow<'static, str>, OwnedValue>)> {
        if ids.is_empty() {
            let mut out = Vec::with_capacity(self.items.len() + 1);
            out.push((0, Self::root_properties(property_names)));
            for entry in &self.items {
                out.push((entry.id, Self::item_properties(&entry.row, property_names)));
            }
            return out;
        }
        ids.iter()
            .filter_map(|&id| {
                if id == 0 {
                    Some((0, Self::root_properties(property_names)))
                } else {
                    self.items
                        .iter()
                        .find(|entry| entry.id == id)
                        .map(|entry| (entry.id, Self::item_properties(&entry.row, property_names)))
                }
            })
            .collect()
    }

    fn command_for_id(&self, id: i32) -> Option<TrayCommand> {
        self.items
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.row.as_ref()?.command.clone())
    }
}

#[derive(Debug, Default, Type, Serialize, PartialEq)]
struct DbusMenuLayout {
    id: i32,
    properties: HashMap<Cow<'static, str>, OwnedValue>,
    children: Vec<Value<'static>>,
}

impl<'a> From<DbusMenuLayout> for Value<'a> {
    fn from(s: DbusMenuLayout) -> Self {
        Value::from(
            zvariant::StructureBuilder::new()
                .add_field(s.id)
                .add_field(s.properties)
                .add_field(s.children)
                .build()
                .expect("DBusMenuLayout 结构有效"),
        )
    }
}

/// `#[zbus::interface]` 会为 `#[zbus(signal)]` 与属性生成额外的公开 trait/辅助方法，
/// 在二进制 crate 私有模块下隔离 `dead_code` 检查，避免触发 `-D warnings`。
#[allow(dead_code)]
mod dbus_ifaces {
    use super::{DbusMenuLayout, MENU_PATH, MenuState};
    use crate::tray::linux_impl::UnholdKsniTray;
    use ksni::Tray;
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use zbus::fdo;
    use zbus::object_server::SignalEmitter;
    use zbus::zvariant::{ObjectPath, OwnedValue};

    /// UKUI 3.0 / 3.1 / 4.x 原生 `org.kde.StatusNotifierItem` 实现：
    /// - 导出标准 `Menu = "/MenuBar"`，交由 `ukui-panel` / `ukui-sni` 内置的 `libdbusmenu-qt` 渲染原生菜单并精准锚定在托盘图标旁（彻底解决 Wayland/X11 自绘弹窗飘屏问题）。
    /// - 仍保留 `ContextMenu(x, y)` 兜底：若极旧宿主未能导入 DBusMenu 而回退调用 `ContextMenu`，仍可弹出本地菜单。
    pub(super) struct UkuiItem(pub(super) UnholdKsniTray);

    #[zbus::interface(name = "org.kde.StatusNotifierItem")]
    impl UkuiItem {
        pub(super) fn activate(&mut self, x: i32, y: i32) {
            self.0.activate(x, y);
        }

        fn context_menu(&self, x: i32, y: i32) {
            self.0.show_menu(x, y);
        }

        fn secondary_activate(&mut self, x: i32, y: i32) {
            self.0.secondary_activate(x, y);
        }

        fn scroll(&self, _delta: i32, _orientation: &str) {}

        fn provide_xdg_activation_token(&self, _token: &str) {}

        #[zbus(property)]
        pub(super) fn menu(&self) -> ObjectPath<'static> {
            ObjectPath::from_static_str_unchecked(MENU_PATH)
        }

        #[zbus(property)]
        pub(super) fn item_is_menu(&self) -> bool {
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
        pub(super) fn icon_name(&self) -> String {
            self.0.icon_name()
        }

        #[zbus(property)]
        pub(super) fn icon_theme_path(&self) -> String {
            self.0.icon_theme_path()
        }

        #[zbus(property)]
        pub(super) fn icon_pixmap(&self) -> Vec<ksni::Icon> {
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

        #[zbus(signal)]
        async fn new_title(ctxt: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_icon(ctxt: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_attention_icon(ctxt: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_overlay_icon(ctxt: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_tool_tip(ctxt: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_status(ctxt: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
    }

    /// 面向 `libdbusmenu-qt5`（UKUI 3.0 / 3.1）与 `ukui-sni`（UKUI 4.x）的 `com.canonical.dbusmenu` 服务端。
    pub(super) struct UkuiDbusMenu {
        pub(super) state: Arc<Mutex<MenuState>>,
    }

    #[zbus::interface(name = "com.canonical.dbusmenu")]
    impl UkuiDbusMenu {
        pub(super) fn get_layout(
            &self,
            parent_id: i32,
            recursion_depth: i32,
            property_names: Vec<String>,
        ) -> fdo::Result<(u32, DbusMenuLayout)> {
            let mut state = self
                .state
                .lock()
                .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
            state
                .build_layout(parent_id, recursion_depth, &property_names)
                .ok_or_else(|| fdo::Error::InvalidArgs("parentId not found".into()))
        }

        fn get_group_properties(
            &self,
            ids: Vec<i32>,
            property_names: Vec<String>,
        ) -> fdo::Result<Vec<(i32, HashMap<Cow<'static, str>, OwnedValue>)>> {
            let state = self
                .state
                .lock()
                .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
            Ok(state.group_properties(&ids, &property_names))
        }

        fn get_property(&self, id: i32, name: String) -> fdo::Result<OwnedValue> {
            let state = self
                .state
                .lock()
                .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
            let filter = [name];
            let props = if id == 0 {
                MenuState::root_properties(&filter)
            } else {
                let entry = state
                    .items
                    .iter()
                    .find(|entry| entry.id == id)
                    .ok_or_else(|| fdo::Error::InvalidArgs("id not found".into()))?;
                MenuState::item_properties(&entry.row, &filter)
            };
            props
                .into_values()
                .next()
                .ok_or_else(|| fdo::Error::InvalidArgs("property not found".into()))
        }

        pub(super) fn event(
            &self,
            id: i32,
            event_id: String,
            _data: OwnedValue,
            _timestamp: u32,
        ) -> fdo::Result<()> {
            if event_id != "clicked" {
                return Ok(());
            }
            let (tray, cmd) = {
                let state = self
                    .state
                    .lock()
                    .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
                (state.tray.clone(), state.command_for_id(id))
            };
            if let Some(cmd) = cmd {
                tray.dispatch_command(cmd);
            }
            Ok(())
        }

        fn event_group(
            &self,
            events: Vec<(i32, String, OwnedValue, u32)>,
        ) -> fdo::Result<Vec<i32>> {
            let mut not_found = Vec::new();
            for (id, event_id, _data, _timestamp) in events {
                if event_id != "clicked" {
                    continue;
                }
                let (tray, cmd, exists) = {
                    let state = self
                        .state
                        .lock()
                        .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
                    let exists = id == 0 || state.items.iter().any(|entry| entry.id == id);
                    (state.tray.clone(), state.command_for_id(id), exists)
                };
                if !exists {
                    not_found.push(id);
                } else if let Some(cmd) = cmd {
                    tray.dispatch_command(cmd);
                }
            }
            Ok(not_found)
        }

        pub(super) fn about_to_show(&self, id: i32) -> fdo::Result<bool> {
            if id != 0 {
                return Ok(false);
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
            let changed = state.sync_rows();
            Ok(changed || !state.fetched)
        }

        fn about_to_show_group(&self, ids: Vec<i32>) -> fdo::Result<(Vec<i32>, Vec<i32>)> {
            let mut need_update = Vec::new();
            let mut not_found = Vec::new();
            let mut state = self
                .state
                .lock()
                .map_err(|_| fdo::Error::Failed("menu state poisoned".into()))?;
            for id in ids {
                if id == 0 {
                    if state.sync_rows() || !state.fetched {
                        need_update.push(0);
                    }
                } else if !state.items.iter().any(|entry| entry.id == id) {
                    not_found.push(id);
                }
            }
            Ok((need_update, not_found))
        }

        #[zbus(property)]
        pub(super) fn version(&self) -> u32 {
            3
        }

        #[zbus(property)]
        pub(super) fn text_direction(&self) -> &'static str {
            "ltr"
        }

        #[zbus(property)]
        pub(super) fn status(&self) -> &'static str {
            "normal"
        }

        #[zbus(property)]
        pub(super) fn icon_theme_path(&self) -> Vec<String> {
            let Ok(state) = self.state.lock() else {
                return Vec::new();
            };
            let path = state.tray.icon_theme_path();
            if path.is_empty() {
                Vec::new()
            } else {
                vec![path]
            }
        }

        #[zbus(signal)]
        async fn items_properties_updated(
            ctxt: &SignalEmitter<'_>,
            updated_props: Vec<(i32, HashMap<Cow<'static, str>, OwnedValue>)>,
            removed_props: Vec<(i32, Vec<Cow<'static, str>>)>,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn layout_updated(
            ctxt: &SignalEmitter<'_>,
            revision: u32,
            parent: i32,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn item_activation_requested(
            ctxt: &SignalEmitter<'_>,
            id: i32,
            timestamp: u32,
        ) -> zbus::Result<()>;
    }
}

use dbus_ifaces::{UkuiDbusMenu, UkuiItem};

fn connect_session_bus(
    name: &str,
    tray: UnholdKsniTray,
    menu_state: Arc<Mutex<MenuState>>,
) -> Result<blocking::Connection, Box<dyn std::error::Error>> {
    // 提权（pkexec / sudo -> root）运行时，用户态 dbus-daemon 拒绝 EUID=0 的 EXTERNAL 认证；
    // 若直接调用 libc::seteuid 会经 glibc SIGSETXID 改变全进程所有线程凭据。
    // 因此在独立的一次性拨号线程中通过 Linux SYS_setresuid 仅将该线程 EUID 切为桌面会话用户，
    // 直接 connect 会话总线 Unix 套接字并完成 SASL EXTERNAL 握手与名称注册（禁用内部自动线程），
    // 返回 root 线程后再启动执行器驱动线程，保证所有常驻线程均保持 root 权限。
    if crate::system::is_elevated()
        && let Some(session_uid) = crate::system::linux_session_uid()
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixStream};

        let owned_name = name.to_owned();
        let dial_result = std::thread::Builder::new()
            .name("unhold-dbus-dial".into())
            .spawn(move || -> Result<zbus::Connection, String> {
                // SAFETY: Linux SYS_setresuid 仅修改当前调用线程的凭据，不影响同进程其他线程。
                let keep = libc::uid_t::MAX as libc::c_long;
                let rc = unsafe {
                    libc::syscall(libc::SYS_setresuid, keep, session_uid as libc::c_long, keep)
                };
                if rc != 0 {
                    return Err(format!(
                        "切换 D-Bus 拨号线程 EUID 至 {session_uid} 失败: {}",
                        std::io::Error::last_os_error()
                    ));
                }

                let address = zbus::Address::session().map_err(|e| e.to_string())?;
                let sock_addr = match address.transport() {
                    zbus::address::Transport::Unix(unix) => match unix.path() {
                        zbus::address::transport::UnixSocket::File(path) => {
                            SocketAddr::from_pathname(path).map_err(|e| e.to_string())?
                        }
                        zbus::address::transport::UnixSocket::Abstract(name) => {
                            SocketAddr::from_abstract_name(name.as_encoded_bytes())
                                .map_err(|e| e.to_string())?
                        }
                        other => return Err(format!("不支持的会话总线 Unix 地址: {other}")),
                    },
                    other => return Err(format!("不支持的会话总线传输类型: {other}")),
                };

                let stream = UnixStream::connect_addr(&sock_addr).map_err(|e| e.to_string())?;
                stream.set_nonblocking(true).map_err(|e| e.to_string())?;

                zbus::block_on(async {
                    zbus::connection::Builder::async_io_unix_stream(stream)
                        .user_id(session_uid)
                        .internal_executor(false)
                        .name(owned_name.as_str())?
                        .serve_at(SNI_PATH, UkuiItem(tray))?
                        .serve_at(MENU_PATH, UkuiDbusMenu { state: menu_state })?
                        .build()
                        .await
                })
                .map_err(|e| e.to_string())
            })?
            .join()
            .map_err(|_| "D-Bus 拨号线程异常中止")?;

        let conn = dial_result?;
        let executor = conn.executor().clone();
        std::thread::Builder::new()
            .name("unhold-tray-ukui-exec".into())
            .spawn(move || {
                zbus::block_on(async move {
                    while !executor.is_empty() {
                        executor.tick().await;
                    }
                });
            })?;
        return Ok(blocking::Connection::from(conn));
    }

    let connection = blocking::connection::Builder::session()?
        .name(name)?
        .serve_at(SNI_PATH, UkuiItem(tray))?
        .serve_at(MENU_PATH, UkuiDbusMenu { state: menu_state })?
        .build()?;
    Ok(connection)
}

pub(super) fn register(tray: UnholdKsniTray) -> Result<UkuiHandle, Box<dyn std::error::Error>> {
    // ksni 从 1 开始计数，避免注册失败后回退时争用同一个名称。
    let name = format!("org.kde.StatusNotifierItem-{}-0", std::process::id());
    let menu_state = Arc::new(Mutex::new(MenuState::new(tray.clone())));
    let connection = connect_session_bus(&name, tray, Arc::clone(&menu_state))?;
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
    let handle = UkuiHandle {
        connection: connection.clone(),
        menu_state,
    };
    // 面板重启后需要重新注册。代理在监听期间持有服务连接。
    std::thread::Builder::new()
        .name("unhold-tray-ukui".into())
        .spawn(move || {
            let _keep_alive = connection;
            for _ in owners.flatten() {
                if let Err(err) = register() {
                    tracing::warn!("UKUI 托盘重新注册失败，{err}");
                }
            }
        })?;
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{TrayCommand, TrayDevices};
    use std::sync::{Arc, mpsc};

    #[test]
    fn ukui_exports_native_dbusmenu_and_keeps_left_click_and_icons() {
        let (tx, rx) = mpsc::channel();
        let devices = TrayDevices::default();
        let make = |path| {
            let tx = tx.clone();
            UnholdKsniTray::new(
                Arc::clone(&devices),
                Arc::new(move |cmd| tx.send(cmd).unwrap()),
                path,
            )
        };

        let tray = make(Some("/data/icons".into()));
        let mut item = UkuiItem(tray.clone());
        assert_eq!(item.menu().as_str(), "/MenuBar");
        assert!(!item.item_is_menu());
        item.activate(10, 20);
        assert_eq!(rx.try_recv().unwrap(), TrayCommand::ShowMain);
        assert_eq!(item.icon_name(), "unhold");
        assert_eq!(item.icon_theme_path(), "/data/icons");

        let menu = UkuiDbusMenu {
            state: Arc::new(Mutex::new(MenuState::new(tray))),
        };
        assert_eq!(menu.version(), 3);
        assert_eq!(menu.text_direction(), "ltr");
        assert_eq!(menu.status(), "normal");
        assert_eq!(menu.icon_theme_path(), vec!["/data/icons".to_string()]);
        // 首次 AboutToShow(0) 在尚未拉取布局时返回 true，促使 libdbusmenu-qt5 立即拉取。
        assert!(menu.about_to_show(0).unwrap());
        let (rev1, layout) = menu.get_layout(0, 1, Vec::new()).unwrap();
        assert_eq!(rev1, 1);
        assert_eq!(layout.id, 0);
        assert!(!layout.children.is_empty());
        // 布局未变化时第二次 AboutToShow(0) 返回 false，避免无谓重拉。
        assert!(!menu.about_to_show(0).unwrap());

        // 设备热插拔后 AboutToShow(0) 检测到变化并返回 true，revision 递增。
        devices.lock().unwrap().push(TrayDevice {
            label: "弹出 USB_DISK".into(),
            command: Some(TrayCommand::EjectDevice("usb1".into())),
        });
        assert!(menu.about_to_show(0).unwrap());
        let (rev2, layout2) = menu.get_layout(0, 1, Vec::new()).unwrap();
        assert_eq!(rev2, 2);
        assert!(!layout2.children.is_empty());

        // 点击新设备项应精准触发对应命令，且 opened/closed 事件不报错。
        let first_id = menu.state.lock().unwrap().items[0].id;
        menu.event(0, "opened".into(), OwnedValue::from(0i32), 0)
            .unwrap();
        menu.event(first_id, "clicked".into(), OwnedValue::from(0i32), 0)
            .unwrap();
        assert_eq!(
            rx.try_recv().unwrap(),
            TrayCommand::EjectDevice("usb1".into())
        );

        let fallback = UkuiItem(make(None));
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
