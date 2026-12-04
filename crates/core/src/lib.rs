//! Core (graph-state): state machine tiket, queue, editor, anti-livelock.
//!
//! Fase 0: hanya sesi MCP. State machine tiket + plan-hidup (D23) dan
//! anti-livelock (D24) masuk di Fase 1 (T-1.5, T-1.9, T-1.10).

pub mod sessions;
