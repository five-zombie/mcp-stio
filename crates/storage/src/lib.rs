//! Storage foundation (T-0.6): SQLite (rusqlite bundled) + migration runner
//! dengan backup pra-migrasi + secret service (master key di luar SQLite).
//!
//! Pragma: WAL, foreign_keys ON, busy_timeout 5000, synchronous NORMAL.
//! FK aktif default; extension loading dimatikan oleh rusqlite `bundled`
//! build (SQLITE_OMIT_LOAD_EXTENSION).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod accounts;
pub mod auth;
pub mod db;
pub mod operations;
pub mod secrets;
pub mod tickets;
pub mod tunnels;
pub mod upstreams;
pub mod workspaces;
