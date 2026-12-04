//! Sesi MCP in-memory (T-0.4): id acak 32-hex, TTL idle.
//!
//! Sesi memang state memori — mati saat restart; klien MCP melakukan
//! handshake ulang (lihat docs/mcp-protocol.md). Persistance sesi
//! tidak direncanakan (D7: queue juga tidak direplay).

use std::collections::HashMap;
use std::sync::Mutex;

pub struct Sessions {
    map: Mutex<HashMap<String, i64>>, // id → last_seen_ms
    ttl_ms: i64,
}

impl Sessions {
    pub fn new(ttl_ms: i64) -> Sessions {
        Sessions {
            map: Mutex::new(HashMap::new()),
            ttl_ms,
        }
    }

    /// Buat sesi baru; id acak 32-hex.
    pub fn create(&self, now_ms: i64) -> String {
        let mut bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
        let id = hex::encode(bytes);
        self.map.lock().unwrap().insert(id.clone(), now_ms);
        id
    }

    /// Validasi + perpanjang sesi; false bila tidak ada atau kedaluwarsa.
    pub fn touch(&self, id: &str, now_ms: i64) -> bool {
        let mut map = self.map.lock().unwrap();
        match map.get(id) {
            Some(&seen) if now_ms - seen <= self.ttl_ms => {
                map.insert(id.to_string(), now_ms);
                true
            }
            _ => {
                map.remove(id);
                false
            }
        }
    }

    pub fn count(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_dan_touch() {
        let s = Sessions::new(30_000);
        let id = s.create(1000);
        assert_eq!(id.len(), 32);
        assert_eq!(s.count(), 1);
        assert!(s.touch(&id, 2000));
        assert!(!s.touch("tidak-ada", 2000));
    }

    #[test]
    fn sesi_kedaluwarsa_ditolak_dan_dihapus() {
        let s = Sessions::new(100);
        let id = s.create(1000);
        assert!(!s.touch(&id, 2000)); // 1000ms > ttl 100ms
        assert_eq!(s.count(), 0); // dihapus saat dicek
    }

    #[test]
    fn id_unik() {
        let s = Sessions::new(60_000);
        let a = s.create(1);
        let b = s.create(1);
        assert_ne!(a, b);
        assert_eq!(s.count(), 2);
    }
}
