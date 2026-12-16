//! Per-file quiesce (T-2.3, F2c, D17): holds edit/read access on an affected
//! file while a commit is in progress.
//!
//! Pure state machine (explicit time via `now_ms`) so it is deterministic to
//! test; real async scheduling lives in the upper layer. Cycle:
//! `begin` (acquire hold or wait) → during hold, `access` edit/read is
//! returned as `Blocked` and recorded → `finish` releases the hold, resumes
//! held accesses, and promotes a waiting commit.
//!
//! Deadline-bounded hold: `expire` releases holds past the limit so a
//! preflight/stitch failure does not turn into a deadlock (D17).

use std::collections::BTreeMap;

/// Kind of access that can be held during quiesce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Edit,
    Read,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// Hold acquired; `deadline_at` is the quiesce duration limit.
    Acquired { deadline_at: i64 },
    /// File is held by another commit → wait; resumed on release.
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessResult {
    Allowed,
    /// Held during quiesce; caller waits for `finish`/`expire`.
    Blocked,
}

/// An edit/read action held during quiesce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedOp {
    pub ticket_id: String,
    pub access: Access,
}

/// Result of releasing a hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    /// Accesses held during the hold, to be resumed against the new trunk.
    pub resumed: Vec<BlockedOp>,
    /// A commit waiting on this file that now becomes the hold owner.
    pub promoted: Option<String>,
}

/// Result of an expired hold (force-released by `expire`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    pub path: String,
    pub commit_id: String,
    pub resumed: Vec<BlockedOp>,
    pub promoted: Option<String>,
}

#[derive(Debug, Clone)]
struct Hold {
    commit_id: String,
    deadline_at: i64,
}

#[derive(Debug, Default)]
struct FileGate {
    holder: Option<Hold>,
    waiting: Vec<String>,
    blocked: Vec<BlockedOp>,
}

impl FileGate {
    fn is_empty(&self) -> bool {
        self.holder.is_none() && self.waiting.is_empty() && self.blocked.is_empty()
    }
}

/// Per-file quiesce gate. A file is held by at most one commit;
/// different files are independent (a commit on another file is not blocked).
#[derive(Debug)]
pub struct QuiesceGate {
    timeout_ms: i64,
    files: BTreeMap<String, FileGate>,
}

impl QuiesceGate {
    pub fn new(hold_timeout_ms: i64) -> Self {
        QuiesceGate {
            timeout_ms: hold_timeout_ms,
            files: BTreeMap::new(),
        }
    }

    pub fn timeout_ms(&self) -> i64 {
        self.timeout_ms
    }

    /// Acquire a hold for `commit_id` on `path`. If the file is held by
    /// another commit, this request is queued (`Deferred`).
    pub fn begin(&mut self, path: &str, commit_id: &str, now_ms: i64) -> Begin {
        let timeout = self.timeout_ms;
        let gate = self.files.entry(path.to_string()).or_default();
        match &gate.holder {
            None => {
                let deadline_at = now_ms + timeout;
                gate.holder = Some(Hold {
                    commit_id: commit_id.to_string(),
                    deadline_at,
                });
                Begin::Acquired { deadline_at }
            }
            Some(h) if h.commit_id == commit_id => Begin::Acquired {
                deadline_at: h.deadline_at,
            },
            Some(_) => {
                if !gate.waiting.iter().any(|c| c == commit_id) {
                    gate.waiting.push(commit_id.to_string());
                }
                Begin::Deferred
            }
        }
    }

    /// Attempt an edit/read. If the file is held by another commit → `Blocked` and
    /// the action is recorded for resumption. The hold owner itself is always `Allowed`.
    pub fn access(
        &mut self,
        path: &str,
        ticket_id: &str,
        access: Access,
        _now_ms: i64,
    ) -> AccessResult {
        match self.files.get_mut(path) {
            Some(gate) => match &gate.holder {
                Some(h) if h.commit_id != ticket_id => {
                    gate.blocked.push(BlockedOp {
                        ticket_id: ticket_id.to_string(),
                        access,
                    });
                    AccessResult::Blocked
                }
                _ => AccessResult::Allowed,
            },
            None => AccessResult::Allowed,
        }
    }

    /// Release the hold owned by `commit_id`; resume held accesses and promote
    /// a waiting commit. Idempotent if not the hold owner.
    pub fn finish(&mut self, path: &str, commit_id: &str, now_ms: i64) -> Released {
        let timeout = self.timeout_ms;
        let Some(gate) = self.files.get_mut(path) else {
            return Released {
                resumed: Vec::new(),
                promoted: None,
            };
        };
        match &gate.holder {
            Some(h) if h.commit_id == commit_id => {}
            _ => {
                return Released {
                    resumed: Vec::new(),
                    promoted: None,
                };
            }
        }

        let resumed = std::mem::take(&mut gate.blocked);
        let promoted = if gate.waiting.is_empty() {
            gate.holder = None;
            None
        } else {
            let next = gate.waiting.remove(0);
            gate.holder = Some(Hold {
                commit_id: next.clone(),
                deadline_at: now_ms + timeout,
            });
            Some(next)
        };
        let done = gate.is_empty();
        if done {
            self.files.remove(path);
        }
        Released { resumed, promoted }
    }

    /// Release all holds past the deadline (anti-deadlock).
    pub fn expire(&mut self, now_ms: i64) -> Vec<Expired> {
        let expired: Vec<(String, String)> = self
            .files
            .iter()
            .filter_map(|(path, gate)| match &gate.holder {
                Some(h) if h.deadline_at <= now_ms => Some((path.clone(), h.commit_id.clone())),
                _ => None,
            })
            .collect();

        let mut out = Vec::new();
        for (path, commit_id) in expired {
            let released = self.finish(&path, &commit_id, now_ms);
            out.push(Expired {
                path,
                commit_id,
                resumed: released.resumed,
                promoted: released.promoted,
            });
        }
        out
    }

    pub fn is_held(&self, path: &str) -> bool {
        self.files
            .get(path)
            .map(|g| g.holder.is_some())
            .unwrap_or(false)
    }

    pub fn blocked_count(&self, path: &str) -> usize {
        self.files.get(path).map(|g| g.blocked.len()).unwrap_or(0)
    }

    /// Remove any active hold, queued wait, or blocked access for `commit_id` on `path`.
    /// Used on buffer discard/rollback so stale gate entries cannot linger (`I2-A.3`).
    pub fn cancel(&mut self, path: &str, commit_id: &str, now_ms: i64) {
        let is_holder = self
            .files
            .get(path)
            .and_then(|g| g.holder.as_ref())
            .is_some_and(|h| h.commit_id == commit_id);
        if is_holder {
            self.finish(path, commit_id, now_ms);
        }
        let mut remove_path = false;
        if let Some(gate) = self.files.get_mut(path) {
            gate.waiting.retain(|c| c != commit_id);
            gate.blocked.retain(|op| op.ticket_id != commit_id);
            remove_path = gate.is_empty();
        }
        if remove_path {
            self.files.remove(path);
        }
    }

    /// Remove all holds, queued waits, and blocked accesses whose commit/ticket id starts with `prefix`.
    pub fn cancel_prefix(&mut self, prefix: &str, now_ms: i64) {
        let paths: Vec<String> = self.files.keys().cloned().collect();
        for path in paths {
            let holder_id = self
                .files
                .get(&path)
                .and_then(|g| g.holder.as_ref())
                .filter(|h| h.commit_id.starts_with(prefix))
                .map(|h| h.commit_id.clone());
            if let Some(cid) = holder_id {
                self.finish(&path, &cid, now_ms);
            }
            let mut remove_path = false;
            if let Some(gate) = self.files.get_mut(&path) {
                gate.waiting.retain(|c| !c.starts_with(prefix));
                gate.blocked.retain(|op| !op.ticket_id.starts_with(prefix));
                remove_path = gate.is_empty();
            }
            if remove_path {
                self.files.remove(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_blocks_edit_read_then_resumes() {
        let mut gate = QuiesceGate::new(1_000);
        assert_eq!(
            gate.begin("a.rs", "A", 0),
            Begin::Acquired { deadline_at: 1_000 }
        );

        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 10),
            AccessResult::Blocked
        );
        assert_eq!(
            gate.access("a.rs", "B", Access::Read, 11),
            AccessResult::Blocked
        );
        assert_eq!(gate.blocked_count("a.rs"), 2);

        // The hold owner may access its own file (no self-deadlock).
        assert_eq!(
            gate.access("a.rs", "A", Access::Edit, 12),
            AccessResult::Allowed
        );

        let released = gate.finish("a.rs", "A", 20);
        assert_eq!(released.promoted, None);
        assert_eq!(released.resumed.len(), 2);
        assert_eq!(gate.blocked_count("a.rs"), 0);

        // After release, B's access is allowed.
        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 21),
            AccessResult::Allowed
        );
    }

    #[test]
    fn other_commit_waits_then_is_promoted() {
        let mut gate = QuiesceGate::new(500);
        assert!(matches!(gate.begin("a.rs", "A", 0), Begin::Acquired { .. }));
        assert_eq!(gate.begin("a.rs", "B", 1), Begin::Deferred);
        // Repeated waits do not duplicate the entry.
        assert_eq!(gate.begin("a.rs", "B", 2), Begin::Deferred);

        let released = gate.finish("a.rs", "A", 3);
        assert_eq!(released.promoted, Some("B".to_string()));
        assert!(gate.is_held("a.rs"), "hold is passed to B");

        // B is now the holder: begin is idempotent.
        assert!(matches!(gate.begin("a.rs", "B", 4), Begin::Acquired { .. }));
        let done = gate.finish("a.rs", "B", 5);
        assert_eq!(done.promoted, None);
        assert!(!gate.is_held("a.rs"));
    }

    #[test]
    fn deadline_releases_hold_and_resumes_access() {
        let mut gate = QuiesceGate::new(100);
        assert_eq!(
            gate.begin("a.rs", "A", 0),
            Begin::Acquired { deadline_at: 100 }
        );
        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 50),
            AccessResult::Blocked
        );

        // Not past the deadline yet.
        assert!(gate.expire(99).is_empty());
        assert!(gate.is_held("a.rs"));

        // Past the deadline → hold is force-released, held accesses are resumed.
        let expired = gate.expire(100);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].commit_id, "A");
        assert_eq!(expired[0].resumed.len(), 1);
        assert!(!gate.is_held("a.rs"));
    }

    #[test]
    fn different_files_do_not_block_each_other() {
        let mut gate = QuiesceGate::new(1_000);
        assert!(matches!(gate.begin("a.rs", "A", 0), Begin::Acquired { .. }));
        // Hold on a.rs does not block another file.
        assert_eq!(
            gate.access("b.rs", "A", Access::Edit, 1),
            AccessResult::Allowed
        );
        assert!(matches!(gate.begin("b.rs", "B", 1), Begin::Acquired { .. }));

        // Each still blocks its own file.
        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 2),
            AccessResult::Blocked
        );
        assert_eq!(
            gate.access("b.rs", "A", Access::Edit, 2),
            AccessResult::Blocked
        );
    }

    #[test]
    fn finish_by_non_holder_has_no_effect() {
        let mut gate = QuiesceGate::new(1_000);
        gate.begin("a.rs", "A", 0);
        let released = gate.finish("a.rs", "B", 1);
        assert_eq!(
            released,
            Released {
                resumed: Vec::new(),
                promoted: None
            }
        );
        assert!(gate.is_held("a.rs"), "A's hold remains");
    }
}
