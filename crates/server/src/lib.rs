//! Server library exports for `mcp-studio`.
//!
//! Zero unwrap/expect in production code — enforced by lint (coding-rules.md).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod agent_support;
pub mod auth;
pub mod capability_api;
pub mod cloudflare_api;
pub mod commands_api;
pub mod config;
pub mod contract_watchers_api;
pub mod control;
pub mod dashboard_oauth;
pub mod diagnostics_parser;
pub mod disputes_api;
pub mod gh_ops;
pub mod git_ops;
pub mod http;
pub mod knowledges;
pub mod lifecycle;
pub mod logging;
pub mod mcp;
pub mod mcp_guides;
pub mod memories_api;
pub mod oauth_provider;
pub mod observability;
pub mod outbound;
pub mod proxy;
pub mod proxy_api;
pub mod proxy_hub;
pub mod proxy_hub_api;
pub mod raw_assets;
pub mod raw_assets_api;
pub mod raw_assets_extract;
pub mod resources;
pub mod tickets_api;
pub(crate) mod timing;
pub mod tls;
pub mod tools;
pub mod tunnel;
pub mod tunnel_api;
pub mod tunnel_hosts_api;
pub mod updater;
pub mod virtual_editor;
pub mod workspaces_api;

pub use config::Config;
pub use http::{AppState, SharedState, build_state};

/// Release version injected from the Git tag by CI (`build.rs`), falling back to `Cargo.toml`.
pub const VERSION: &str = match option_env!("MCP_STUDIO_BUILD_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};
