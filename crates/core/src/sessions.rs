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
    /// Persistent body UUID claimed via `session_id: null` on this transport session.
    /// Prevents parallel turn-1 calls from minting duplicate persistent sessions.
    persistent_id: Option<String>,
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
                persistent_id: None,
            },
        );
        id
    }

    /// Validate + extend a session; false if missing, expired, or
    /// binding does not match (different workspace/token).
    pub fn touch_bound(&self, id: &str, binding: &str, now_ms: i64) -> bool {
        let mut map = crate::lock(&self.map);
        match map.get_mut(id) {
            Some(e) if e.binding == binding && now_ms - e.last_seen <= self.ttl_ms => {
                e.last_seen = now_ms;
                true
            }
            _ => {
                map.remove(id);
                false
            }
        }
    }

    /// Peek the persistent session UUID previously claimed by this transport `Mcp-Session-Id`
    /// header (if the transport session is still valid for `binding` and not expired).
    pub fn peek_persistent_id(&self, id: &str, binding: &str, now_ms: i64) -> Option<String> {
        let mut map = crate::lock(&self.map);
        match map.get_mut(id) {
            Some(e) if e.binding == binding && now_ms - e.last_seen <= self.ttl_ms => {
                e.last_seen = now_ms;
                e.persistent_id.clone()
            }
            _ => None,
        }
    }

    /// Atomically return the persistent UUID already bound to this transport `Mcp-Session-Id`,
    /// or bind `candidate` if none is bound yet (or if `replace_existing` is true, e.g. when the
    /// previously bound DB session expired). Returns `Some((uuid, newly_bound))` if the transport
    /// session is valid, or `None` if missing/expired/wrong binding.
    pub fn bind_persistent_id(
        &self,
        id: &str,
        binding: &str,
        now_ms: i64,
        candidate: String,
        replace_existing: bool,
    ) -> Option<(String, bool)> {
        let mut map = crate::lock(&self.map);
        match map.get_mut(id) {
            Some(e) if e.binding == binding && now_ms - e.last_seen <= self.ttl_ms => {
                e.last_seen = now_ms;
                if !replace_existing && let Some(existing) = e.persistent_id.clone() {
                    return Some((existing, false));
                }
                e.persistent_id = Some(candidate.clone());
                Some((candidate, true))
            }
            _ => None,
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

    #[test]
    fn persistent_id_binds_atomically_and_survives_touch() {
        let s = Sessions::new(60_000);
        let sid = s.create_bound(1000, "ws:tok");
        assert_eq!(s.peek_persistent_id(&sid, "ws:tok", 1100), None);
        assert_eq!(
            s.bind_persistent_id(&sid, "ws:tok", 1200, "uuid-1".to_string(), false),
            Some(("uuid-1".to_string(), true))
        );
        // Second concurrent bind without replace_existing returns existing uuid-1
        assert_eq!(
            s.bind_persistent_id(&sid, "ws:tok", 1300, "uuid-2".to_string(), false),
            Some(("uuid-1".to_string(), false))
        );
        // touch_bound preserves persistent_id
        assert!(s.touch_bound(&sid, "ws:tok", 1400));
        assert_eq!(
            s.peek_persistent_id(&sid, "ws:tok", 1500),
            Some("uuid-1".to_string())
        );
        // replace_existing swaps to fresh UUID
        assert_eq!(
            s.bind_persistent_id(&sid, "ws:tok", 1600, "uuid-3".to_string(), true),
            Some(("uuid-3".to_string(), true))
        );
        // Wrong binding rejected
        assert_eq!(s.peek_persistent_id(&sid, "ws:other", 1700), None);
    }
}
