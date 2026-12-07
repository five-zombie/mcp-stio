//! [DEPRECATED] Lightweight desktop wrapper for MCP Studio (F21: T-21.1).
//!
//! Scheduled for removal. Do not add features or fixes; active development
//! focuses on the web dashboard (`crates/server`) and CLI.
//!
//! Wraps the local loopback Control Plane Dashboard in a native OS webview
//! (`tao` + `wry` under the `native-webview` feature) with a system tray,
//! strict origin-locked navigation policy, and supervised `mcp-studio` process lifecycle.
//!
//! Default builds are headless-safe (no GTK/WebKitGTK/X11 requirement) so
//! `cargo test --workspace` and CI run cleanly on every OS.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod config;
pub mod navigation;
pub mod supervisor;
pub mod tray;
pub mod webview;
