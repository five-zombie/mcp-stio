//! Storage foundation (T-0.6): SQLite (rusqlite bundled) + migration runner
//! with pre-migration backup + secret service (master key outside SQLite).
//!
//! Pragma: WAL, foreign_keys ON, busy_timeout 5000, synchronous NORMAL.
//! FK on by default; extension loading is disabled by the rusqlite `bundled`
//! build (SQLITE_OMIT_LOAD_EXTENSION).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod accounts;
pub mod agent_support;
pub mod auth;
pub mod capability;
pub mod commands;
pub mod contract_watchers;
pub mod db;
pub mod disputes;
pub mod edit_provenance;
pub mod mcp_sessions;
pub mod memories;
pub mod operations;
pub mod plans;
pub mod probes;
pub mod profile;
pub mod proxy_hub;
pub mod queue;
pub mod read_pool;
pub mod replication;
pub mod reputation;
pub mod secrets;
pub mod symbol_index;
pub mod tickets;
pub mod tunnel_hosts;
pub mod tunnels;
pub mod upstreams;
pub mod webhooks;
pub mod workspaces;
