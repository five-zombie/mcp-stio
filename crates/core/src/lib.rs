//! Core (graph-state): ticket state machine, live plan (D23), anti-livelock
//! (D24), queue. Pure rules live here so they are easy to test
//! deterministically; SQLite access lives in the `storage` crate.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod capability;
pub mod commands;
pub mod cors;
pub mod disputes;
pub mod editor;
pub mod jobs;
pub mod plans;
pub mod policy;
pub mod probes;
pub mod profile;
pub mod proxy;
pub mod queue;
pub mod reputation;
pub mod resources;
pub mod sessions;
pub mod tickets;

use std::sync::{Mutex, MutexGuard};

/// Default loopback bind host for Control Plane, Workspaces, and Proxy Hub listeners.
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";

/// Returns `true` when `host` (without brackets or port) is a standard loopback host literal.
pub fn is_loopback_host(host: &str) -> bool {
    host == DEFAULT_BIND_HOST || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

/// Lock a Mutex with poison recovery (no `unwrap` — coding-rules).
///
/// Another thread panicking must not take down the whole server: data inside
/// the lock is still recovered (`into_inner`), and further invariants are
/// upheld by SQLite transactions and the explicit state machine.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Terminate and reap a child process cleanly without leaking zombies.
/// Already-exited processes (`InvalidInput`) are ignored; unexpected OS errors are reported.
pub fn terminate_child(child: &mut std::process::Child) {
    if let Err(e) = child.kill()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio: failed to kill child process: {e}");
    }
    if let Err(e) = child.wait()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio: failed to reap child process: {e}");
    }
}

/// Remove a temporary/staged file during cleanup, ignoring `NotFound`.
pub fn remove_temp_file(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!(
            "mcp-studio: failed to remove temp file {}: {e}",
            path.display()
        );
    }
}

/// Remove a temporary directory tree during cleanup, ignoring `NotFound`.
pub fn remove_temp_dir(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_dir_all(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!(
            "mcp-studio: failed to remove temp dir {}: {e}",
            path.display()
        );
    }
}

/// Flush directory metadata to disk where supported by the OS/filesystem.
pub fn sync_dir_best_effort(dir: &std::fs::File) {
    if let Err(e) = dir.sync_all()
        && !matches!(
            e.kind(),
            std::io::ErrorKind::Unsupported
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::InvalidInput
        )
    {
        eprintln!("mcp-studio: directory fsync warning: {e}");
    }
}
