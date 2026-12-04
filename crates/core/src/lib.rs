//! Core (graph-state): state machine tiket, plan hidup (D23), anti-livelock
//! (D24), queue. Aturan murni (pure) ditaruh di sini agar mudah dites
//! deterministik; akses SQLite ada di crate `storage`.

pub mod queue;
pub mod sessions;
pub mod tickets;
