//! Webview & system tray runtime (F21: T-21.1).
//!
//! - When compiled with `--features native-webview`: opens a native OS webview window
//!   (`tao` + `wry`) locked to the local Control Plane origin via [`NavigationPolicy`]
//!   plus a native system tray (`tray-icon`) with *Open Dashboard*, *Server Status*,
//!   *Restart Server*, and *Quit*.
//! - When compiled with default (headless-safe) features: launches the supervised
//!   `mcp-studio` server, optionally opens the local Control Plane URL in the OS browser,
//!   and waits for exit while keeping graceful cleanup intact.

use crate::config::DesktopConfig;
use crate::navigation::NavigationPolicy;
use crate::supervisor::ServerSupervisor;

#[cfg(feature = "native-webview")]
pub fn run(cfg: DesktopConfig, mut supervisor: ServerSupervisor) -> Result<(), String> {
    use std::cell::RefCell;
    use std::rc::Rc;

    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::window::WindowBuilder;
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use wry::WebViewBuilder;

    use crate::navigation::{NavigationDecision, open_in_os_browser};
    use crate::tray::{TrayAction, TrayMenuItem, default_tray_menu};

    let url = supervisor.url();
    let policy = NavigationPolicy::for_local_control_plane(supervisor.host(), supervisor.port());

    let event_loop = EventLoopBuilder::new().build();
    let window = WindowBuilder::new()
        .with_title(&cfg.window_title)
        .with_inner_size(tao::dpi::LogicalSize::new(
            f64::from(cfg.window_width),
            f64::from(cfg.window_height),
        ))
        .build(&event_loop)
        .map_err(|e| format!("failed to create desktop window: {e}"))?;

    let nav_policy = policy.clone();
    let webview = WebViewBuilder::new()
        .with_url(&url)
        .with_navigation_handler(move |target_url| match nav_policy.evaluate(&target_url) {
            NavigationDecision::AllowInWebview => true,
            NavigationDecision::OpenExternalBrowser(ext) => {
                let _ = open_in_os_browser(&ext);
                false
            }
            NavigationDecision::Deny(_) => false,
        })
        .build(&window)
        .map_err(|e| format!("failed to create native webview: {e}"))?;

    // Build native system tray menu (best-effort if desktop environment has no tray host).
    let tray_menu = Menu::new();
    for item in default_tray_menu() {
        let mi = MenuItem::with_id(item.id, item.label, true, None);
        let _ = tray_menu.append(&mi);
    }
    let _tray_icon = TrayIconBuilder::new()
        .with_tooltip(&cfg.window_title)
        .with_menu(Box::new(tray_menu))
        .build()
        .ok();

    let sup = Rc::new(RefCell::new(supervisor));
    let menu_rx = MenuEvent::receiver();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        while let Ok(menu_evt) = menu_rx.try_recv() {
            if let Some(action) = TrayMenuItem::action_for_id(menu_evt.id.0.as_str()) {
                match action {
                    TrayAction::OpenDashboard => {
                        window.set_visible(true);
                        window.set_focus();
                        let target = sup.borrow().url();
                        let _ = webview.load_url(&target);
                    }
                    TrayAction::ServerStatus => {
                        let st = sup.borrow_mut().status();
                        eprintln!("[mcp-studio-desktop] server status: {st}");
                    }
                    TrayAction::RestartServer => match sup.borrow_mut().restart() {
                        Ok(st) => {
                            eprintln!("[mcp-studio-desktop] server restarted: {st}");
                            let target = sup.borrow().url();
                            let _ = webview.load_url(&target);
                        }
                        Err(e) => {
                            eprintln!("[mcp-studio-desktop] server restart failed: {e}");
                        }
                    },
                    TrayAction::Quit => {
                        sup.borrow_mut().stop();
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }
        }

        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            sup.borrow_mut().stop();
            *control_flow = ControlFlow::Exit;
        }
    });
}

#[cfg(not(feature = "native-webview"))]
pub fn run(cfg: DesktopConfig, mut supervisor: ServerSupervisor) -> Result<(), String> {
    use crate::navigation::open_in_os_browser;

    let url = supervisor.url();
    let _policy = NavigationPolicy::for_local_control_plane(supervisor.host(), supervisor.port());
    let status = supervisor.status();
    eprintln!("[mcp-studio-desktop] Control Plane ready: {status}");
    eprintln!(
        "[mcp-studio-desktop] Built without `native-webview` feature; rebuild with `--features native-webview` for embedded tao+wry window & system tray."
    );
    if cfg.open_browser_fallback {
        let _ = open_in_os_browser(&url);
    }

    // Keep supervisor alive until the user presses Enter or sends SIGINT/SIGTERM.
    eprintln!("[mcp-studio-desktop] Press Enter to stop mcp-studio and exit...");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    supervisor.stop();
    Ok(())
}
