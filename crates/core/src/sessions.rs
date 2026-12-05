//! Sesi MCP in-memory (T-0.4): id acak 32-hex, TTL idle.
//!
//! Sesi memang state memori — mati saat restart; klien MCP melakukan
//! handshake ulang (lihat docs/mcp-protocol.md). Persistance sesi
//! tidak direncanakan (D7: queue juga tidak direplay).
//!
//! Setiap sesi membawa `binding` (`workspace_id:subject` token pembuatnya, F3c)
//! agar session tidak dapat dipakai lintas workspace/token.

use std::collections::HashMap;
use std::sync::Mutex;

struct Entry {
    last_seen: i64,
    binding: String,
}

/// Batas atas sesi MCP aktif in-memory untuk mencegah memory growth tak terbatas.
pub const MAX_SESSIONS: usize = 4096;

pub struct Sessions {
    map: Mutex<HashMap<String, Entry>>, // id → entry
    ttl_ms: i64,
}

impl Sessions {
    pub fn new(ttl_ms: i64) -> Sessions {
        Sessions {
            map: Mutex::new(HashMap::new()),
            ttl_ms,
        }
    }

    /// Buat sesi baru; id acak 32-hex. `binding` = identitas workspace+token.
    /// Memangkas sesi kedaluwarsa dan menegakkan batas `MAX_SESSIONS` (evict terlama).
    pub fn create_bound(&self, now_ms: i64, binding: &str) -> String {
        let mut bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
        let id = hex::encode(bytes);
        let mut map = crate::lock(&self.map);
        if map.len() >= MAX_SESSIONS {
            let ttl = self.ttl_ms;
            map.retain(|_, e| now_ms.saturating_sub(e.last_seen) <= ttl);
            if map.len() >= MAX_SESSIONS
                && let Some(oldest_id) = map
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_id);
            }
        }
        map.insert(
            id.clone(),
            Entry {
                last_seen: now_ms,
                binding: binding.to_string(),
            },
        );
        id
    }

    /// Validasi + perpanjang sesi; false bila tidak ada, kedaluwarsa, atau
    /// binding tidak cocok (workspace/token berbeda).
    pub fn touch_bound(&self, id: &str, binding: &str, now_ms: i64) -> bool {
        let mut map = crate::lock(&self.map);
        match map.get(id) {
            Some(e) if e.binding == binding && now_ms - e.last_seen <= self.ttl_ms => {
                map.insert(
                    id.to_string(),
                    Entry {
                        last_seen: now_ms,
                        binding: binding.to_string(),
                    },
                );
                true
            }
            _ => {
                map.remove(id);
                false
            }
        }
    }

    pub fn count(&self) -> usize {
        crate::lock(&self.map).len()
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_dan_touch() {
        let s = Sessions::new(30_000);
        let id = s.create_bound(1000, "ws:token");
        assert_eq!(id.len(), 32);
        assert_eq!(s.count(), 1);
        assert!(s.touch_bound(&id, "ws:token", 2000));
        assert!(!s.touch_bound("tidak-ada", "ws:token", 2000));
    }

    #[test]
    fn sesi_kedaluwarsa_ditolak_dan_dihapus() {
        let s = Sessions::new(100);
        let id = s.create_bound(1000, "ws:token");
        assert!(!s.touch_bound(&id, "ws:token", 2000)); // 1000ms > ttl 100ms
        assert_eq!(s.count(), 0); // dihapus saat dicek
    }

    #[test]
    fn binding_beda_ditolak() {
        let s = Sessions::new(30_000);
        let id = s.create_bound(1000, "ws:a");
        // token/workspace lain tidak boleh memakai sesi ini
        assert!(!s.touch_bound(&id, "ws:b", 1100));
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn id_unik() {
        let s = Sessions::new(60_000);
        let a = s.create_bound(1, "x");
        let b = s.create_bound(1, "x");
        assert_ne!(a, b);
        assert_eq!(s.count(), 2);
    }
}
