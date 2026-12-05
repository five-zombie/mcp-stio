//! In-memory MCP sessions (T-0.4): random 32-hex id, idle TTL.
//!
//! A session is indeed memory state — it dies on restart; the MCP client performs
//! a fresh handshake (see docs/mcp-protocol.md). Session persistence is
//! not planned (D7: the queue is not replayed either).
//!
//! Each session carries a `binding` (`workspace_id:subject` of the token that created it, F3c)
//! so a session cannot be used across workspaces/tokens.

use std::collections::HashMap;
use std::sync::Mutex;

struct Entry {
    last_seen: i64,
    binding: String,
}

/// Upper bound on in-memory active MCP sessions to prevent unbounded memory growth.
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

    /// Create a new session; random 32-hex id. `binding` = workspace+token identity.
    /// Trims expired sessions and enforces the `MAX_SESSIONS` limit (evicts oldest).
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

    /// Validate + extend a session; false if missing, expired, or
    /// binding does not match (different workspace/token).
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
    fn create_and_touch() {
        let s = Sessions::new(30_000);
        let id = s.create_bound(1000, "ws:token");
        assert_eq!(id.len(), 32);
        assert_eq!(s.count(), 1);
        assert!(s.touch_bound(&id, "ws:token", 2000));
        assert!(!s.touch_bound("does-not-exist", "ws:token", 2000));
    }

    #[test]
    fn session_expired_rejected_and_deleted() {
        let s = Sessions::new(100);
        let id = s.create_bound(1000, "ws:token");
        assert!(!s.touch_bound(&id, "ws:token", 2000)); // 1000ms > ttl 100ms
        assert_eq!(s.count(), 0); // removed when checked
    }

    #[test]
    fn different_binding_rejected() {
        let s = Sessions::new(30_000);
        let id = s.create_bound(1000, "ws:a");
        // another token/workspace must not use this session
        assert!(!s.touch_bound(&id, "ws:b", 1100));
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn id_unique() {
        let s = Sessions::new(60_000);
        let a = s.create_bound(1, "x");
        let b = s.create_bound(1, "x");
        assert_ne!(a, b);
        assert_eq!(s.count(), 2);
    }
}
