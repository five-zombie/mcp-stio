//! Entry point for `mcp-studio-desktop` (F21: T-21.1).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use mcp_studio_desktop::config::{
    ConfigError, DesktopConfig, pick_loopback_port, resolve_server_binary,
};
use mcp_studio_desktop::supervisor::ServerSupervisor;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match DesktopConfig::from_args_and_env(&args, |k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(ConfigError::HelpRequested) => {
            println!("{}", mcp_studio_desktop::config::help_text());
            return;
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let current_exe = std::env::current_exe().ok();
    let path_env = std::env::var_os("PATH");
    let Some(server_bin) = resolve_server_binary(
        cfg.server_bin.as_deref(),
        current_exe.as_deref(),
        path_env.as_deref(),
    ) else {
        eprintln!("error: {}", ConfigError::ServerBinaryNotFound);
        std::process::exit(2);
    };

    let port = match pick_loopback_port(&cfg.host, cfg.preferred_port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let mut supervisor = ServerSupervisor::new(server_bin, cfg.clone(), port);
    if let Err(e) = supervisor.start() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    if let Err(e) = mcp_studio_desktop::webview::run(cfg, supervisor) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
