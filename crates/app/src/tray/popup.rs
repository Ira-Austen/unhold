use super::{Callback, TrayDevice};
use crate::{TrayMenu, TrayMenuRow};
use slint::winit_030::winit::event::{ElementState, WindowEvent};
use slint::winit_030::winit::keyboard::{Key, NamedKey};
use slint::{ComponentHandle, ModelRc, VecModel};
#[cfg(target_os = "linux")]
use std::cell::Cell;

#[cfg(target_os = "linux")]
thread_local! {
    static CREATING: Cell<bool> = const { Cell::new(false) };
    static CURRENT: Cell<slint::Weak<TrayMenu>> = Cell::default();
}

#[cfg(target_os = "linux")]
pub(crate) fn creating_tray_menu() -> bool {
    CREATING.get()
}

fn bind_menu(menu: &TrayMenu, rows: Vec<Option<TrayDevice>>, callback: Callback) {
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
        if let Some(menu) = weak.upgrade() {
            let _ = menu.hide();
            callback(command.clone());
        }
    });
}

fn should_dismiss(event: &WindowEvent, had_focus: &mut bool) -> bool {
    match event {
        // X11 的 MapNotify 会先报告初始焦点，经常为 false。
        WindowEvent::Focused(focused) => std::mem::replace(had_focus, *focused) && !focused,
        // 部分窗口管理器不给 PopupMenu 键盘焦点，鼠标离开时也要能收起。
        WindowEvent::CursorLeft { .. } => !*had_focus,
        WindowEvent::KeyboardInput { event, .. } => {
            event.state == ElementState::Pressed
                && event.logical_key == Key::Named(NamedKey::Escape)
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
pub(super) fn show(x: i32, y: i32, rows: Vec<Option<TrayDevice>>, callback: Callback) {
    use slint::winit_030::winit::platform::wayland::ActiveEventLoopExtWayland;
    use slint::winit_030::{EventResult, WinitWindowAccessor};

    if let Err(err) = slint::winit_030::invoke_from_active_event_loop(move |event_loop| {
        if let Some(previous) = CURRENT.take().upgrade() {
            let _ = previous.hide();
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
        bind_menu(&menu, rows, callback);
        let mut had_focus = false;
        menu.window().on_winit_window_event(move |window, event| {
            if should_dismiss(event, &mut had_focus) {
                let _ = window.hide();
                return EventResult::PreventDefault;
            }
            EventResult::Propagate
        });

        // 显示前确定位置，避免连续右击时旧菜单异步显示在新菜单上方。
        if !event_loop.is_wayland() {
            for monitor in event_loop.available_monitors() {
                let origin = monitor.position();
                let bounds = monitor.size();
                let right = origin.x + bounds.width as i32;
                let bottom = origin.y + bounds.height as i32;
                if (origin.x..right).contains(&x) && (origin.y..bottom).contains(&y) {
                    let size =
                        slint::LogicalSize::new(menu.get_menu_width(), menu.get_menu_height())
                            .to_physical(monitor.scale_factor() as f32);
                    let left = x.min(right - size.width as i32).max(origin.x);
                    let top = if y + size.height as i32 <= bottom {
                        y
                    } else {
                        y - size.height as i32
                    };
                    menu.window()
                        .set_position(slint::PhysicalPosition::new(left, top.max(origin.y)));
                    break;
                }
            }
        }
        if let Err(err) = menu.show() {
            tracing::warn!("显示托盘菜单失败，{err}");
        } else {
            CURRENT.set(menu.as_weak());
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
    use std::{rc::Rc, sync::Arc};

    struct TestPlatform;

    impl Platform for TestPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn initial_unfocused_event_does_not_dismiss_the_popup() {
        let mut focused = false;
        assert!(!should_dismiss(&WindowEvent::Focused(false), &mut focused));
        assert!(!should_dismiss(&WindowEvent::Focused(true), &mut focused));
        assert!(should_dismiss(&WindowEvent::Focused(false), &mut focused));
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
