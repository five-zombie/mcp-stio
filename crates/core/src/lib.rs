//! Core (graph-state): state machine tiket, plan hidup (D23), anti-livelock
//! (D24), queue. Aturan murni (pure) ditaruh di sini agar mudah dites
//! deterministik; akses SQLite ada di crate `storage`.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod cors;
pub mod editor;
pub mod jobs;
pub mod policy;
pub mod proxy;
pub mod queue;
pub mod sessions;
pub mod tickets;

use std::sync::{Mutex, MutexGuard};

/// Lock Mutex dengan pemulihan poison (tanpa `unwrap` — coding-rules).
///
/// Thread lain yang panic tidak boleh mematikan seluruh server: data di
/// dalam lock tetap dipulihkan (`into_inner`), dan invariant lanjutan dijaga
/// oleh transaksi SQLite serta state machine eksplisit.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
