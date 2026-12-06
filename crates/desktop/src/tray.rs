//! System tray menu model & action dispatch (F21: T-21.1).
//!
//! Defines the exact operator menu items required by the desktop wrapper:
//! - *Open Dashboard*
//! - *Server Status*
//! - *Restart Server*
//! - *Quit*

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayAction {
    OpenDashboard,
    ServerStatus,
    RestartServer,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayMenuItem {
    pub id: &'static str,
    pub label: &'static str,
    pub action: TrayAction,
}

pub const TRAY_ID_OPEN_DASHBOARD: &str = "tray.open_dashboard";
pub const TRAY_ID_SERVER_STATUS: &str = "tray.server_status";
pub const TRAY_ID_RESTART_SERVER: &str = "tray.restart_server";
pub const TRAY_ID_QUIT: &str = "tray.quit";

/// Default ordered system tray menu for MCP Studio Desktop.
pub fn default_tray_menu() -> Vec<TrayMenuItem> {
    vec![
        TrayMenuItem {
            id: TRAY_ID_OPEN_DASHBOARD,
            label: "Open Dashboard",
            action: TrayAction::OpenDashboard,
        },
        TrayMenuItem {
            id: TRAY_ID_SERVER_STATUS,
            label: "Server Status",
            action: TrayAction::ServerStatus,
        },
        TrayMenuItem {
            id: TRAY_ID_RESTART_SERVER,
            label: "Restart Server",
            action: TrayAction::RestartServer,
        },
        TrayMenuItem {
            id: TRAY_ID_QUIT,
            label: "Quit",
            action: TrayAction::Quit,
        },
    ]
}

impl TrayMenuItem {
    pub fn action_for_id(id: &str) -> Option<TrayAction> {
        match id {
            TRAY_ID_OPEN_DASHBOARD => Some(TrayAction::OpenDashboard),
            TRAY_ID_SERVER_STATUS => Some(TrayAction::ServerStatus),
            TRAY_ID_RESTART_SERVER => Some(TrayAction::RestartServer),
            TRAY_ID_QUIT => Some(TrayAction::Quit),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_menu_exposes_all_required_actions() {
        let items = default_tray_menu();
        let labels: Vec<&str> = items.iter().map(|i| i.label).collect();
        assert_eq!(
            labels,
            vec!["Open Dashboard", "Server Status", "Restart Server", "Quit"]
        );
        for item in &items {
            assert_eq!(TrayMenuItem::action_for_id(item.id), Some(item.action));
        }
        assert_eq!(TrayMenuItem::action_for_id("unknown"), None);
    }
}
