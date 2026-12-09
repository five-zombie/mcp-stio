//! Webview & system tray runtime (F21: T-21.1) — Zero-Port In-Process Architecture.
//!
//! - When compiled with `--features native-webview`: opens a native OS webview window
//!   (`tao` + `wry`) intercepting `mcpstudio://localhost/...` requests and dispatching them
//!   directly in-process via `InProcessSupervisor`, plus a native system tray (`tray-icon`).
//! - When compiled with default (headless-safe) features: initializes the in-process server,
//!   prints status, and waits for exit.

use crate::config::DesktopConfig;
use crate::supervisor::InProcessSupervisor;

#[cfg(feature = "native-webview")]
pub fn run(cfg: DesktopConfig, supervisor: InProcessSupervisor) -> Result<(), String> {
    use std::rc::Rc;

    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::window::WindowBuilder;
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use wry::WebViewBuilder;

    use crate::navigation::{NavigationDecision, open_in_os_browser};
    use crate::tray::{TrayAction, TrayMenuItem, default_tray_menu};

    let event_loop = EventLoopBuilder::new().build();
    let window = WindowBuilder::new()
        .with_title(&cfg.window_title)
        .with_inner_size(tao::dpi::LogicalSize::new(
            f64::from(cfg.window_width),
            f64::from(cfg.window_height),
        ))
        .build(&event_loop)
        .map_err(|e| format!("failed to create desktop window: {e}"))?;

    let sup = Rc::new(supervisor);
    let sup_custom = sup.clone();

    let _webview = WebViewBuilder::new()
        .with_url(crate::config::DESKTOP_START_URL)
        .with_custom_protocol(
            crate::config::DESKTOP_PROTOCOL_SCHEME.into(),
            move |_webview_id, request| {
                let uri = request.uri();
                let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
                let method = request.method().as_str();
                let req_headers: Vec<(String, String)> = request
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str()
                            .ok()
                            .map(|s| (k.as_str().to_string(), s.to_string()))
                    })
                    .collect();
                let body = request.body().clone();

                let (status, headers, bytes) =
                    sup_custom.dispatch_blocking(path_and_query, method, &req_headers, body);

                let mut resp_builder = axum::http::Response::builder().status(status.as_u16());
                for (k, v) in headers.iter() {
                    resp_builder = resp_builder.header(k.as_str(), v.as_bytes());
                }
                resp_builder
                    .body(std::borrow::Cow::Owned(bytes))
                    .unwrap_or_else(|_| {
                        axum::http::Response::new(std::borrow::Cow::Borrowed(
                            b"internal error".as_slice(),
                        ))
                    })
            },
        )
        .with_navigation_handler(move |target_url| {
            if target_url.starts_with(&format!("{}://", crate::config::DESKTOP_PROTOCOL_SCHEME)) {
                return true;
            }
            match crate::navigation::NavigationPolicy::evaluate_external(&target_url) {
                NavigationDecision::OpenExternalBrowser(ext) => {
                    if let Err(e) = open_in_os_browser(&ext) {
                        eprintln!(
                            "mcp-studio-desktop: failed to open external URL in browser: {e}"
                        );
                    }
                    false
                }
                NavigationDecision::Deny(_) => false,
                NavigationDecision::AllowInWebview => true,
            }
        })
        .build(&window)
        .map_err(|e| format!("failed to create native webview: {e}"))?;

    let tray_menu = Menu::new();
    for item in default_tray_menu() {
        let mi = MenuItem::with_id(item.id, item.label, true, None);
        tray_menu
            .append(&mi)
            .map_err(|e| format!("failed to append tray menu item '{}': {e}", item.id))?;
    }
    let _tray_icon = match TrayIconBuilder::new()
        .with_tooltip(&cfg.window_title)
        .with_menu(Box::new(tray_menu))
        .build()
    {
        Ok(icon) => Some(icon),
        Err(e) => {
            eprintln!("mcp-studio-desktop: system tray icon unavailable: {e}");
            None
        }
    };

    let menu_rx = MenuEvent::receiver();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        while let Ok(menu_evt) = menu_rx.try_recv() {
            if let Some(action) = TrayMenuItem::action_for_id(menu_evt.id.0.as_str()) {
                match action {
                    TrayAction::OpenDashboard => {
                        window.set_visible(true);
                        window.set_window_icon(None);
                        window.set_focus();
                    }
                    TrayAction::ServerStatus => {
                        eprintln!(
                            "[mcp-studio-desktop] zero-port in-process Control Plane active (0 TCP sockets)"
                        );
                    }
                    TrayAction::RestartServer => {
                        eprintln!(
                            "[mcp-studio-desktop] in-process state reset not required (zero-port)"
                        );
                    }
                    TrayAction::Quit => {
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
            *control_flow = ControlFlow::Exit;
        }
    });
}

#[cfg(not(feature = "native-webview"))]
pub fn run(cfg: DesktopConfig, _supervisor: InProcessSupervisor) -> Result<(), String> {
    eprintln!("[mcp-studio-desktop] In-process zero-port Control Plane ready.");
    eprintln!(
        "[mcp-studio-desktop] Built without `native-webview` feature; rebuild with `--features native-webview` for embedded tao+wry window."
    );
    if cfg.open_browser_fallback {
        eprintln!(
            "[mcp-studio-desktop] Note: In zero-port desktop mode without native-webview, UI runs in-process via custom protocol. Start mcp-studio normally for browser access."
        );
    }
    eprintln!("[mcp-studio-desktop] Press Enter to exit...");
    let mut line = String::new();
    if let Err(e) = std::io::stdin().read_line(&mut line) {
        eprintln!("[mcp-studio-desktop] stdin read ended: {e}");
    }
    Ok(())
}
