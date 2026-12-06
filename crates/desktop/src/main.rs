//! Entry point for `mcp-studio-desktop` (F21: T-21.1).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::sync::Arc;

use mcp_studio_desktop::config::{ConfigError, DesktopConfig};
use mcp_studio_desktop::supervisor::InProcessSupervisor;
use mcp_studio_server::config::{Config as ServerConfig, EnvLookup, Level};
use mcp_studio_server::logging::Logger;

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

    let data_dir = cfg
        .data_dir
        .clone()
        .unwrap_or_else(|| ServerConfig::default().resolve_data_dir(&EnvLookup::from_process()));
    let logger = Arc::new(Logger::new(Level::Info));

    let supervisor =
        match InProcessSupervisor::init_and_start(data_dir, cfg.trusted_dirs.clone(), logger) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        };

    if let Err(e) = mcp_studio_desktop::webview::run(cfg, supervisor) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
