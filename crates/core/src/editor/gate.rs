//! Quiesce per berkas (T-2.3, F2c, D17): menahan edit/read pada berkas
//! terdampak selama commit berjalan.
//!
//! State machine murni (waktu eksplisit lewat `now_ms`) agar deterministik
//! untuk diuji; penjadwalan async nyata ada di lapisan atas. Siklus:
//! `begin` (ambil hold atau menunggu) → selama hold, `access` edit/read
//! dikembalikan `Blocked` dan dicatat → `finish` melepas hold, melanjutkan
//! akses tertahan, dan mempromosikan commit yang menunggu.
//!
//! Hold berdeadline: `expire` melepas hold yang melewati batas sehingga
//! kegagalan preflight/stitch tidak berubah menjadi deadlock (D17).

use std::collections::BTreeMap;

/// Jenis akses yang bisa ditahan selama quiesce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Edit,
    Read,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// Hold didapat; `deadline_at` batas durasi quiesce.
    Acquired { deadline_at: i64 },
    /// Berkas sedang di-hold commit lain → tunggu; dilanjutkan saat lepas.
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessResult {
    Allowed,
    /// Ditahan selama quiesce; pemanggil menunggu `finish`/`expire`.
    Blocked,
}

/// Aksi edit/read yang ditahan selama quiesce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedOp {
    pub ticket_id: String,
    pub access: Access,
}

/// Hasil pelepasan hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    /// Akses yang tertahan selama hold, untuk dilanjutkan terhadap trunk baru.
    pub resumed: Vec<BlockedOp>,
    /// Commit yang menunggu berkas ini dan kini menjadi pemegang hold.
    pub promoted: Option<String>,
}

/// Hasil hold yang kedaluwarsa (dilepas paksa oleh `expire`).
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

/// Gerbang quiesce per berkas. Satu berkas dipegang paling banyak satu commit;
/// berkas berbeda independen (commit file lain tidak tertahan).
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

    /// Ambil hold untuk `commit_id` pada `path`. Bila berkas sedang dipegang
    /// commit lain, request ini masuk daftar tunggu (`Deferred`).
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

    /// Coba edit/read. Bila berkas sedang di-hold commit lain → `Blocked` dan
    /// aksi dicatat untuk dilanjutkan. Pemegang hold sendiri selalu `Allowed`.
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

    /// Lepas hold milik `commit_id`; lanjutkan akses tertahan dan promosikan
    /// commit yang menunggu. Idempoten bila bukan pemegang hold.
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

    /// Lepas semua hold yang melewati deadline (anti-deadlock).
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_menahan_edit_read_lalu_dilanjutkan() {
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

        // Pemegang hold boleh mengakses berkasnya sendiri (tidak self-deadlock).
        assert_eq!(
            gate.access("a.rs", "A", Access::Edit, 12),
            AccessResult::Allowed
        );

        let released = gate.finish("a.rs", "A", 20);
        assert_eq!(released.promoted, None);
        assert_eq!(released.resumed.len(), 2);
        assert_eq!(gate.blocked_count("a.rs"), 0);

        // Setelah lepas, akses B diizinkan.
        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 21),
            AccessResult::Allowed
        );
    }

    #[test]
    fn commit_lain_menunggu_lalu_dipromosikan() {
        let mut gate = QuiesceGate::new(500);
        assert!(matches!(gate.begin("a.rs", "A", 0), Begin::Acquired { .. }));
        assert_eq!(gate.begin("a.rs", "B", 1), Begin::Deferred);
        // Menunggu berulang tidak menggandakan entri.
        assert_eq!(gate.begin("a.rs", "B", 2), Begin::Deferred);

        let released = gate.finish("a.rs", "A", 3);
        assert_eq!(released.promoted, Some("B".to_string()));
        assert!(gate.is_held("a.rs"), "hold diteruskan ke B");

        // B kini pemegang: begin idempoten.
        assert!(matches!(gate.begin("a.rs", "B", 4), Begin::Acquired { .. }));
        let done = gate.finish("a.rs", "B", 5);
        assert_eq!(done.promoted, None);
        assert!(!gate.is_held("a.rs"));
    }

    #[test]
    fn deadline_melepas_hold_dan_melanjutkan_akses() {
        let mut gate = QuiesceGate::new(100);
        assert_eq!(
            gate.begin("a.rs", "A", 0),
            Begin::Acquired { deadline_at: 100 }
        );
        assert_eq!(
            gate.access("a.rs", "B", Access::Edit, 50),
            AccessResult::Blocked
        );

        // Belum lewat deadline.
        assert!(gate.expire(99).is_empty());
        assert!(gate.is_held("a.rs"));

        // Lewat deadline → hold dilepas paksa, akses tertahan dilanjutkan.
        let expired = gate.expire(100);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].commit_id, "A");
        assert_eq!(expired[0].resumed.len(), 1);
        assert!(!gate.is_held("a.rs"));
    }

    #[test]
    fn berkas_berbeda_tidak_saling_menahan() {
        let mut gate = QuiesceGate::new(1_000);
        assert!(matches!(gate.begin("a.rs", "A", 0), Begin::Acquired { .. }));
        // Hold di a.rs tidak menahan berkas lain.
        assert_eq!(
            gate.access("b.rs", "A", Access::Edit, 1),
            AccessResult::Allowed
        );
        assert!(matches!(gate.begin("b.rs", "B", 1), Begin::Acquired { .. }));

        // Masing-masing tetap menahan berkasnya sendiri.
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
    fn finish_bukan_pemegang_tidak_berefek() {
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
        assert!(gate.is_held("a.rs"), "hold A tetap ada");
    }
}
