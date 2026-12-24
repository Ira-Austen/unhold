use super::{Callback, TrayDevice};
use crate::{TrayMenu, TrayMenuRow};
use slint::winit_030::winit::event::{ElementState, WindowEvent};
use slint::winit_030::winit::keyboard::{Key, NamedKey};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::rc::Rc;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

/// X11 面板（如 UOS dde-dock / 银河麒麟 ukui-panel）在右键触发后的短时间内可能回抢焦点，
/// 保护窗口期内忽略 FocusOut，防止菜单“刚弹出就消失”。
const FOCUS_LOSS_GRACE: Duration = Duration::from_millis(300);

/// 点击托盘图标本身时，外部点击监听会在按下阶段收起旧菜单；随后释放阶段若在同一位置再次触发，
/// 应视为“关闭切换”而非立刻重开。
const OUTSIDE_DISMISS_COOLDOWN: Duration = Duration::from_millis(300);
const OUTSIDE_DISMISS_RADIUS_PX: i32 = 48;

#[cfg(target_os = "linux")]
struct ActivePopup {
    id: u64,
    menu: slint::Weak<TrayMenu>,
    alive: Arc<AtomicBool>,
}

#[cfg(target_os = "linux")]
thread_local! {
    static CREATING: Cell<bool> = const { Cell::new(false) };
    static NEXT_MENU_ID: Cell<u64> = const { Cell::new(1) };
    static CURRENT: Cell<Option<ActivePopup>> = const { Cell::new(None) };
    static LAST_OUTSIDE_DISMISS: Cell<Option<(Instant, i32, i32)>> = const { Cell::new(None) };
}

#[cfg(target_os = "linux")]
pub(crate) fn creating_tray_menu() -> bool {
    CREATING.get()
}

/// 隐藏当前打开的托盘菜单（供左键唤起主窗口、退出应用等场景调用）。
#[cfg(target_os = "linux")]
pub(crate) fn hide() {
    if let Some(active) = CURRENT.take() {
        active.alive.store(false, Ordering::Release);
        if let Some(previous) = active.menu.upgrade() {
            let _ = previous.hide();
        }
    }
}

/// 仅当当前活动菜单仍为指定 `menu_id` 时清理状态，防止旧菜单异步回调误伤新菜单。
#[cfg(target_os = "linux")]
fn clear_current_if(menu_id: u64) -> Option<ActivePopup> {
    let active = CURRENT.take()?;
    if active.id == menu_id {
        active.alive.store(false, Ordering::Release);
        Some(active)
    } else {
        CURRENT.set(Some(active));
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PopupDismissState {
    opened_at: Instant,
    had_focus: bool,
    had_cursor_entered: bool,
    x11_outside_watcher: bool,
}

impl PopupDismissState {
    fn new(opened_at: Instant, x11_outside_watcher: bool) -> Self {
        Self {
            opened_at,
            had_focus: false,
            had_cursor_entered: false,
            x11_outside_watcher,
        }
    }

    fn should_dismiss(&mut self, event: &WindowEvent, now: Instant) -> bool {
        match event {
            // X11 MapNotify 阶段可能先报告 Focused(false)，且面板在刚弹出时可能短暂回抢焦点；
            // 仅在真正获得过焦点且过了保护期后再失焦，才自动收起菜单。
            WindowEvent::Focused(focused) => {
                let prev = std::mem::replace(&mut self.had_focus, *focused);
                prev && !focused && now.saturating_duration_since(self.opened_at) >= FOCUS_LOSS_GRACE
            }
            WindowEvent::CursorEntered { .. } => {
                self.had_cursor_entered = true;
                false
            }
            // 有 X11 外部点击监听时不再因鼠标移出菜单而误关；无监听（如 Wayland 或无 XInput2）时，
            // 也必须先经历过 CursorEntered 才在离开时收起，避免弹出瞬间在边缘触发误消失。
            WindowEvent::CursorLeft { .. } => {
                !self.x11_outside_watcher && !self.had_focus && self.had_cursor_entered
            }
            WindowEvent::KeyboardInput { event, .. } => {
                event.state == ElementState::Pressed
                    && event.logical_key == Key::Named(NamedKey::Escape)
            }
            _ => false,
        }
    }
}

/// 判断是否应抑制由“点击托盘图标关闭菜单后的释放事件”导致的立刻重弹。
fn is_recent_outside_dismiss(
    last: Option<(Instant, i32, i32)>,
    now: Instant,
    x: i32,
    y: i32,
) -> bool {
    let Some((at, dx, dy)) = last else {
        return false;
    };
    now.saturating_duration_since(at) <= OUTSIDE_DISMISS_COOLDOWN
        && (x - dx).abs() <= OUTSIDE_DISMISS_RADIUS_PX
        && (y - dy).abs() <= OUTSIDE_DISMISS_RADIUS_PX
}

/// 在目标显示器物理像素边界内计算菜单左上角位置，自动贴合底部/顶部任务栏并避免越界。
#[allow(clippy::too_many_arguments)]
fn place_popup_in_monitor(
    anchor_x: i32,
    anchor_y: i32,
    popup_w: i32,
    popup_h: i32,
    mon_x: i32,
    mon_y: i32,
    mon_w: i32,
    mon_h: i32,
) -> (i32, i32) {
    let right = mon_x + mon_w;
    let bottom = mon_y + mon_h;
    let max_left = (right - popup_w).max(mon_x);
    let max_top = (bottom - popup_h).max(mon_y);
    let left = anchor_x.min(max_left).max(mon_x);
    let top = if anchor_y + popup_h <= bottom {
        anchor_y
    } else {
        anchor_y - popup_h
    };
    (left, top.clamp(mon_y, max_top))
}

/// 仅对鼠标左/中/右键（X11 button 1..=3）判定为外部点击，忽略滚轮（4..=7）。
fn is_dismiss_mouse_button(detail: u32) -> bool {
    matches!(detail, 1..=3)
}

fn point_in_rect(px: i32, py: i32, left: i32, top: i32, width: i32, height: i32) -> bool {
    px >= left && px < left + width && py >= top && py < top + height
}

fn bind_menu(
    menu: &TrayMenu,
    rows: Vec<Option<TrayDevice>>,
    callback: Callback,
    #[cfg(target_os = "linux")] menu_id: u64,
    #[cfg(target_os = "linux")] alive: Arc<AtomicBool>,
) {
    menu.set_separators(rows.iter().filter(|row| row.is_none()).count() as i32);
    let model = rows
        .iter()
        .map(|row| match row {
            Some(item) => TrayMenuRow {
                label: item.label.as_str().into(),
                enabled: item.command.is_some(),
                separator: false,
            },
            None => TrayMenuRow {
                separator: true,
                ..Default::default()
            },
        })
        .collect::<VecModel<_>>();
    menu.set_rows(ModelRc::new(model));
    let weak = menu.as_weak();
    menu.on_choose(move |index| {
        let Some(Some(item)) = rows.get(index as usize) else {
            return;
        };
        let Some(command) = &item.command else { return };
        #[cfg(target_os = "linux")]
        {
            alive.store(false, Ordering::Release);
            let _ = clear_current_if(menu_id);
        }
        if let Some(menu) = weak.upgrade() {
            let _ = menu.hide();
            callback(command.clone());
        }
    });
}

/// X11 下读取真实指针物理坐标，规避部分面板在高分屏下传递逻辑坐标或 (0, 0) 的问题。
#[cfg(target_os = "linux")]
fn query_x11_pointer() -> Option<(i32, i32)> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::ConnectionExt as _;
    use x11rb::rust_connection::RustConnection;

    let (conn, screen_num) = RustConnection::connect(None).ok()?;
    let root = conn.setup().roots.get(screen_num)?.root;
    let reply = conn.query_pointer(root).ok()?.reply().ok()?;
    Some((i32::from(reply.root_x), i32::from(reply.root_y)))
}

/// X11 下在菜单窗口映射后置顶并主动获取输入焦点（供 Escape 与 Alt+Tab 使用），
/// 同时启动无抓握的 XInput2 根窗口点击监听，实现“点击菜单外任意位置立即收起且不阻塞目标点击”。
#[cfg(target_os = "linux")]
fn activate_x11_popup_and_watch(
    xwindow: u32,
    fallback_rect: (i32, i32, i32, i32),
    menu_id: u64,
    menu_weak: slint::Weak<TrayMenu>,
    alive: Arc<AtomicBool>,
) -> bool {
    use x11rb::connection::Connection;
    use x11rb::protocol::Event;
    use x11rb::protocol::xinput::{self, ConnectionExt as _};
    use x11rb::protocol::xproto::{
        ChangeWindowAttributesAux, ConfigureWindowAux, ConnectionExt as _, EventMask, InputFocus,
        StackMode,
    };
    use x11rb::rust_connection::RustConnection;
    use x11rb::wrapper::ConnectionExt as _;

    let Ok((conn, screen_num)) = RustConnection::connect(None) else {
        return false;
    };
    let Some(root_win) = conn.setup().roots.get(screen_num).map(|s| s.root) else {
        return false;
    };

    // override_redirect 窗口不受 WM 管辖，主动提升到栈顶并请求焦点以响应 Escape。
    let _ = conn.configure_window(
        xwindow,
        &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
    );
    let _ = conn.set_input_focus(InputFocus::POINTER_ROOT, xwindow, x11rb::CURRENT_TIME);

    // 监听菜单自身 Unmap/Destroy 以便在菜单关闭后自动退出监听线程（零轮询、零泄漏）。
    let _ = conn.change_window_attributes(
        xwindow,
        &ChangeWindowAttributesAux::new().event_mask(EventMask::STRUCTURE_NOTIFY),
    );

    // 启用 XInput2 XI_RawButtonPress（无 pointer grab，绝不会冻结桌面或吞掉点击）。
    let xi_ok = conn
        .xinput_xi_query_version(2, 0)
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|v| v.major_version >= 2)
        && conn
            .xinput_xi_select_events(
                root_win,
                &[xinput::EventMask {
                    deviceid: u16::from(xinput::Device::ALL_MASTER),
                    mask: vec![xinput::XIEventMask::RAW_BUTTON_PRESS],
                }],
            )
            .is_ok();
    let _ = conn.sync();

    if !xi_ok {
        return false;
    }

    std::thread::Builder::new()
        .name("unhold-tray-popup-x11".into())
        .spawn(move || {
            // 若在注册 STRUCTURE_NOTIFY 之前菜单已关闭，立即退出避免线程滞留。
            if !alive.load(Ordering::Acquire) {
                return;
            }

            while alive.load(Ordering::Acquire) {
                let Ok(event) = conn.wait_for_event() else {
                    break;
                };
                match event {
                    Event::UnmapNotify(ev) if ev.window == xwindow => break,
                    Event::DestroyNotify(ev) if ev.window == xwindow => break,
                    Event::XinputRawButtonPress(ev) if is_dismiss_mouse_button(ev.detail) => {
                        if !alive.load(Ordering::Acquire) {
                            break;
                        }
                        let Ok(Ok(ptr)) = conn.query_pointer(root_win).map(|c| c.reply()) else {
                            continue;
                        };
                        let px = i32::from(ptr.root_x);
                        let py = i32::from(ptr.root_y);

                        // 实时读取 X11 窗口几何，确保高分屏下点击区域 100% 精确。
                        let (left, top, width, height) = match (
                            conn.translate_coordinates(xwindow, root_win, 0, 0)
                                .ok()
                                .and_then(|c| c.reply().ok()),
                            conn.get_geometry(xwindow).ok().and_then(|c| c.reply().ok()),
                        ) {
                            (Some(pos), Some(geo)) => (
                                i32::from(pos.dst_x),
                                i32::from(pos.dst_y),
                                i32::from(geo.width),
                                i32::from(geo.height),
                            ),
                            _ => fallback_rect,
                        };

                        if !point_in_rect(px, py, left, top, width, height) {
                            alive.store(false, Ordering::Release);
                            let weak = menu_weak.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if clear_current_if(menu_id).is_some() {
                                    LAST_OUTSIDE_DISMISS.set(Some((Instant::now(), px, py)));
                                }
                                if let Some(menu) = weak.upgrade() {
                                    let _ = menu.hide();
                                }
                            });
                            break;
                        }
                    }
                    _ => {}
                }
            }
        })
        .is_ok()
}

#[cfg(target_os = "linux")]
pub(super) fn show(x: i32, y: i32, rows: Vec<Option<TrayDevice>>, callback: Callback) {
    use slint::winit_030::winit::platform::wayland::ActiveEventLoopExtWayland;
    use slint::winit_030::{EventResult, WinitWindowAccessor};

    if let Err(err) = slint::winit_030::invoke_from_active_event_loop(move |event_loop| {
        let is_wayland = event_loop.is_wayland();
        let (anchor_x, anchor_y) = if is_wayland {
            (x, y)
        } else {
            query_x11_pointer().unwrap_or((x, y))
        };

        // 若已有托盘菜单可见，再次右击直接切换收起。
        if let Some(active) = CURRENT.take() {
            active.alive.store(false, Ordering::Release);
            if let Some(previous) = active.menu.upgrade() {
                let _ = previous.hide();
                return;
            }
        }

        // 若刚因点击托盘图标本身而在按下阶段收起了旧菜单，跳过本次释放重弹。
        let now = Instant::now();
        if is_recent_outside_dismiss(LAST_OUTSIDE_DISMISS.get(), now, anchor_x, anchor_y) {
            LAST_OUTSIDE_DISMISS.set(None);
            return;
        }

        CREATING.set(true);
        let menu = TrayMenu::new();
        CREATING.set(false);
        let menu = match menu {
            Ok(menu) => menu,
            Err(err) => {
                tracing::warn!("创建托盘菜单失败，{err}");
                return;
            }
        };

        let menu_id = NEXT_MENU_ID.with(|cell| {
            let id = cell.get();
            cell.set(id.wrapping_add(1).max(1));
            id
        });
        let alive = Arc::new(AtomicBool::new(true));
        bind_menu(&menu, rows, callback, menu_id, Arc::clone(&alive));

        // X11 下在显示前精确计算物理像素坐标（兼容多屏与高分屏缩放），避免偏移或闪烁。
        let mut fallback_rect = (anchor_x, anchor_y, 300, 200);
        if !is_wayland {
            let monitors: Vec<_> = event_loop.available_monitors().collect();
            let target_monitor = monitors
                .iter()
                .find(|monitor| {
                    let origin = monitor.position();
                    let bounds = monitor.size();
                    point_in_rect(
                        anchor_x,
                        anchor_y,
                        origin.x,
                        origin.y,
                        bounds.width as i32,
                        bounds.height as i32,
                    )
                })
                .cloned()
                .or_else(|| event_loop.primary_monitor())
                .or_else(|| monitors.into_iter().next());

            if let Some(monitor) = target_monitor {
                let origin = monitor.position();
                let bounds = monitor.size();
                let size = slint::LogicalSize::new(menu.get_menu_width(), menu.get_menu_height())
                    .to_physical(monitor.scale_factor() as f32);
                let (left, top) = place_popup_in_monitor(
                    anchor_x,
                    anchor_y,
                    size.width as i32,
                    size.height as i32,
                    origin.x,
                    origin.y,
                    bounds.width as i32,
                    bounds.height as i32,
                );
                fallback_rect = (left, top, size.width as i32, size.height as i32);
                menu.window()
                    .set_position(slint::PhysicalPosition::new(left, top));
            }
        }

        let dismiss_state = Rc::new(Cell::new(PopupDismissState::new(now, false)));
        let dismiss_state_ev = Rc::clone(&dismiss_state);
        let alive_ev = Arc::clone(&alive);
        menu.window().on_winit_window_event(move |window, event| {
            let mut state = dismiss_state_ev.get();
            let dismiss = state.should_dismiss(event, Instant::now());
            dismiss_state_ev.set(state);
            if dismiss {
                alive_ev.store(false, Ordering::Release);
                let _ = clear_current_if(menu_id);
                let _ = window.hide();
                return EventResult::PreventDefault;
            }
            EventResult::Propagate
        });

        if let Err(err) = menu.show() {
            alive.store(false, Ordering::Release);
            tracing::warn!("显示托盘菜单失败，{err}");
            return;
        }

        CURRENT.set(Some(ActivePopup {
            id: menu_id,
            menu: menu.as_weak(),
            alive: Arc::clone(&alive),
        }));

        // X11 下无论合成器是否立即投递 Expose/Focused，均在原生窗口创建并映射完成后
        // 立刻执行同步置顶、请求焦点并启动外部点击监听。
        if !is_wayland {
            let weak_init = menu.as_weak();
            let alive_init = Arc::clone(&alive);
            let state_init = Rc::clone(&dismiss_state);
            let _ = slint::spawn_local(async move {
                let Some(menu) = weak_init.upgrade() else {
                    return;
                };
                let Ok(win) = menu.window().winit_window().await else {
                    return;
                };
                let xid = crate::linux_x11_window_id(&win);
                if xid.is_some() {
                    // 在 winit 自身 X11 连接上完成一次往返，确保 MapWindow 已生效后再置顶/设焦点。
                    let _ = win.inner_position();
                }
                // 立即释放 winit::Window，避免隐藏窗口时残留强引用。
                drop(win);
                if !alive_init.load(Ordering::Acquire) || !menu.window().is_visible() {
                    return;
                }
                let Some(xid) = xid else {
                    return;
                };
                let watching = activate_x11_popup_and_watch(
                    xid,
                    fallback_rect,
                    menu_id,
                    weak_init,
                    alive_init,
                );
                let mut state = state_init.get();
                state.opened_at = Instant::now();
                state.x11_outside_watcher = watching;
                state_init.set(state);
            });
        }
    }) {
        tracing::warn!("无法调度托盘菜单，{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{TrayCommand, TrayDevices, menu_snapshot};
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Platform, WindowAdapter, WindowEvent as Input};
    use slint::winit_030::winit::event::DeviceId;
    use std::{rc::Rc, sync::Arc};

    struct TestPlatform;

    impl Platform for TestPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn initial_focus_bounce_does_not_dismiss_the_popup() {
        let start = Instant::now();
        let mut state = PopupDismissState::new(start, true);
        // 初始 Focused(false) 不收起
        assert!(!state.should_dismiss(&WindowEvent::Focused(false), start));
        // 面板在保护期内（<300ms）短暂抢回焦点导致 Focused(true)->Focused(false)，不误收起
        assert!(!state.should_dismiss(
            &WindowEvent::Focused(true),
            start + Duration::from_millis(20),
        ));
        assert!(!state.should_dismiss(
            &WindowEvent::Focused(false),
            start + Duration::from_millis(80),
        ));
        // 超过保护期后再获得并失去焦点（如 Alt+Tab），应正常收起
        assert!(!state.should_dismiss(
            &WindowEvent::Focused(true),
            start + Duration::from_millis(200),
        ));
        assert!(state.should_dismiss(
            &WindowEvent::Focused(false),
            start + Duration::from_millis(350),
        ));
    }

    #[test]
    fn cursor_left_only_dismisses_without_watcher_and_after_entering() {
        let start = Instant::now();
        let device_id = DeviceId::dummy();

        // 有 X11 外部点击监听时，鼠标移出菜单绝不误关
        let mut with_watcher = PopupDismissState::new(start, true);
        assert!(!with_watcher.should_dismiss(&WindowEvent::CursorEntered { device_id }, start));
        assert!(!with_watcher.should_dismiss(&WindowEvent::CursorLeft { device_id }, start));

        // 无外部点击监听（Wayland / 无 XInput2）时，未进入过的初始 CursorLeft 不误关
        let mut fallback = PopupDismissState::new(start, false);
        assert!(!fallback.should_dismiss(&WindowEvent::CursorLeft { device_id }, start));
        // 进入后再离开且无焦点时收起
        assert!(!fallback.should_dismiss(&WindowEvent::CursorEntered { device_id }, start));
        assert!(fallback.should_dismiss(&WindowEvent::CursorLeft { device_id }, start));
    }

    #[test]
    fn outside_dismiss_cooldown_prevents_immediate_reopen_at_tray_icon() {
        let start = Instant::now();
        let last = Some((start, 1800, 1060));
        // 同一托盘图标附近短时间内释放，抑制重弹
        assert!(is_recent_outside_dismiss(
            last,
            start + Duration::from_millis(120),
            1810,
            1055,
        ));
        // 超过冷却期，允许正常弹出
        assert!(!is_recent_outside_dismiss(
            last,
            start + Duration::from_millis(350),
            1810,
            1055,
        ));
        // 距离较远，不抑制
        assert!(!is_recent_outside_dismiss(
            last,
            start + Duration::from_millis(100),
            1200,
            1055,
        ));
    }

    #[test]
    fn popup_placement_stays_inside_monitor_for_bottom_and_top_panels() {
        // 底部右侧任务栏：菜单向上、向左贴合边界
        assert_eq!(
            place_popup_in_monitor(1900, 1060, 300, 200, 0, 0, 1920, 1080),
            (1620, 860)
        );
        // 顶部任务栏：菜单向下展开
        assert_eq!(
            place_popup_in_monitor(100, 24, 300, 200, 0, 0, 1920, 1080),
            (100, 24)
        );
        // 第二显示器偏移坐标
        assert_eq!(
            place_popup_in_monitor(3800, 1060, 300, 200, 1920, 0, 1920, 1080),
            (3540, 860)
        );
    }

    #[test]
    fn mouse_button_and_rect_helpers_work_as_expected() {
        assert!(is_dismiss_mouse_button(1));
        assert!(is_dismiss_mouse_button(2));
        assert!(is_dismiss_mouse_button(3));
        // X11 滚轮按钮不应触发外部点击关闭
        assert!(!is_dismiss_mouse_button(4));
        assert!(!is_dismiss_mouse_button(5));
        assert!(point_in_rect(100, 200, 100, 200, 300, 150));
        assert!(!point_in_rect(400, 200, 100, 200, 300, 150));
        assert!(!point_in_rect(99, 200, 100, 200, 300, 150));
    }

    #[test]
    fn menu_click_uses_the_displayed_device_even_after_hotplug() {
        slint::platform::set_platform(Box::new(TestPlatform)).unwrap();
        let menu = TrayMenu::new().unwrap();
        let devices = TrayDevices::default();
        let expected = TrayCommand::CancelEject("a".into());
        devices.lock().unwrap().extend([
            TrayDevice {
                label: "不可弹出".into(),
                command: None,
            },
            TrayDevice {
                label: "取消等待".into(),
                command: Some(expected.clone()),
            },
        ]);
        let (tx, rx) = std::sync::mpsc::channel();
        bind_menu(
            &menu,
            menu_snapshot(&devices, false),
            Arc::new(move |cmd| tx.send(cmd).unwrap()),
            #[cfg(target_os = "linux")]
            1,
            #[cfg(target_os = "linux")]
            Arc::new(AtomicBool::new(true)),
        );
        assert_eq!(menu.get_menu_height(), 178.);
        menu.window().set_size(slint::LogicalSize::new(
            menu.get_menu_width(),
            menu.get_menu_height(),
        ));
        menu.show().unwrap();
        devices.lock().unwrap().clear();
        let click = |y| {
            let position = slint::LogicalPosition::new(20., y);
            let button = slint::platform::PointerEventButton::Left;
            menu.window()
                .dispatch_event(Input::PointerPressed { position, button });
            menu.window()
                .dispatch_event(Input::PointerReleased { position, button });
        };
        click(20.);
        click(69.);
        assert!(rx.try_recv().is_err());
        click(50.);
        assert_eq!(rx.try_recv().unwrap(), expected);
        assert!(!menu.window().is_visible());
    }
}
