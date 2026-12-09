//! Core (graph-state): ticket state machine, live plan (D23), anti-livelock
//! (D24), queue. Pure rules live here so they are easy to test
//! deterministically; SQLite access lives in the `storage` crate.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod cors;
pub mod editor;
pub mod jobs;
pub mod plans;
pub mod policy;
pub mod profile;
pub mod proxy;
pub mod queue;
pub mod sessions;
pub mod tickets;

use std::sync::{Mutex, MutexGuard};

/// Default loopback bind host for Control Plane, Workspaces, and Proxy Hub listeners.
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";

/// Lock a Mutex with poison recovery (no `unwrap` — coding-rules).
///
/// Another thread panicking must not take down the whole server: data inside
/// the lock is still recovered (`into_inner`), and further invariants are
/// upheld by SQLite transactions and the explicit state machine.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
