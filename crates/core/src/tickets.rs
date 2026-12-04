//! Domain tiket: state machine, plan hidup (D23), anti-livelock (D24).
//!
//! Semua aturan murni (tanpa I/O) supaya bisa dites deterministik; eksekusi
//! SQL ada di `storage`, orkestrasi tool ada di `server`.

use serde_json::{Value, json};

// ---------------------------------------------------------------- state

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    Open,
    Claimed,
    InProgress,
    Review,
    Blocked,
    Done,
    Cancelled,
    Unfinished,
}

impl TicketState {
    pub fn as_str(self) -> &'static str {
        match self {
            TicketState::Open => "open",
            TicketState::Claimed => "claimed",
            TicketState::InProgress => "in_progress",
            TicketState::Review => "review",
            TicketState::Blocked => "blocked",
            TicketState::Done => "done",
            TicketState::Cancelled => "cancelled",
            TicketState::Unfinished => "unfinished",
        }
    }

    pub fn parse(s: &str) -> Option<TicketState> {
        Some(match s {
            "open" => TicketState::Open,
            "claimed" => TicketState::Claimed,
            "in_progress" => TicketState::InProgress,
            "review" => TicketState::Review,
            "blocked" => TicketState::Blocked,
            "done" => TicketState::Done,
            "cancelled" => TicketState::Cancelled,
            "unfinished" => TicketState::Unfinished,
            _ => return None,
        })
    }

    /// State yang mengizinkan kerja (edit/commit).
    pub fn allows_work(self) -> bool {
        matches!(
            self,
            TicketState::Claimed | TicketState::InProgress | TicketState::Unfinished
        )
    }
}

/// Siapa yang memicu transisi — `unfinished` dan lease-expiry hanya sistem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Agent,
    System,
}

/// Tabel transisi valid (D23): `unfinished` hanya diset sistem.
pub fn can_transition(from: TicketState, to: TicketState, actor: Actor) -> bool {
    use TicketState::*;
    let _ = actor;
    match (from, to) {
        (Open, Claimed)
        | (Open, Blocked)
        | (Open, Cancelled)
        | (Claimed, InProgress)
        | (Claimed, Open) // release / lease habis
        | (Claimed, Cancelled)
        | (InProgress, Review)
        | (InProgress, Claimed) // rework
        | (InProgress, Open) // release
        | (InProgress, Cancelled)
        | (Review, Done)
        | (Review, InProgress) // rework
        | (Unfinished, Claimed)
        | (Unfinished, Open)
        | (Unfinished, Cancelled)
        | (Blocked, Open)
        | (Blocked, Cancelled) => true,
        // `unfinished` hanya oleh sistem, dan hanya dari tiket yang sudah commit (D23).
        (Review, Unfinished) | (Done, Unfinished) => actor == Actor::System,
        _ => false,
    }
}

/// Sistem (propagasi/janitor) boleh menyetel `unfinished` dari review/done.
pub fn system_can_set_unfinished(from: TicketState) -> bool {
    matches!(from, TicketState::Review | TicketState::Done)
}

// ---------------------------------------------------------------- kontrak

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    pub symbol: String,
    pub kind: String, // function|struct|enum|trait|module
    pub signature_json: Value,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefRow {
    pub ticket_id: String,
    pub ref_ticket_id: String,
    pub symbol: String,
    pub baseline_version: u32,
    /// State tiket pemakai saat propagasi — menentukan Notify vs MarkUnfinished.
    pub consumer_state: TicketState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRow {
    pub reader_ticket: String,
    pub read_ticket: String,
    pub last_version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    PlanChanged,
    StaleRef,
    UnfinishedSet,
    ConflictEscalation,
}

impl NoticeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NoticeKind::PlanChanged => "plan_changed",
            NoticeKind::StaleRef => "stale_ref",
            NoticeKind::UnfinishedSet => "unfinished_set",
            NoticeKind::ConflictEscalation => "conflict_escalation",
        }
    }
}

/// Satu aksi propagasi hasil keputusan murni (dieksekusi pemanggil).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropagationAction {
    /// Tiket sedang dikerjakan / open → notice.
    Notify {
        ticket_id: String,
        kind: NoticeKind,
        message: String,
    },
    /// Tiket sudah commit (review/done) → `unfinished` + alasan.
    MarkUnfinished { ticket_id: String, reason: String },
}

/// Keputusan propagasi murni (D23): siapa yang harus dinotice/ditandai
/// ketika kontrak `changed` (di tiket `changed_ticket`) berubah versi.
pub fn plan_propagation(
    changed_ticket: &str,
    changed_symbol: &str,
    new_version: u32,
    refs: &[RefRow],
    readers: &[ReadRow],
) -> Vec<PropagationAction> {
    let message = format!(
        "reference berubah: tiket {changed_ticket} '{changed_symbol}' kini v{new_version}; baca ulang plan dan sesuaikan"
    );
    let mut actions = Vec::new();

    // Lapis deklaratif: pemakai formal — notice wajib; yang sudah commit → unfinished.
    for r in refs {
        if r.ticket_id == changed_ticket {
            continue; // tiket yang berubah sendiri tidak dinotice
        }
        if r.ref_ticket_id != changed_ticket || r.symbol != changed_symbol {
            continue; // hanya pemakai simbol yang berubah
        }
        if r.baseline_version >= new_version {
            continue; // sudah ack versi terbaru
        }
        match r.consumer_state {
            TicketState::Claimed
            | TicketState::InProgress
            | TicketState::Open
            | TicketState::Blocked
            | TicketState::Unfinished => {
                actions.push(PropagationAction::Notify {
                    ticket_id: r.ticket_id.clone(),
                    kind: NoticeKind::PlanChanged,
                    message: message.clone(),
                });
            }
            TicketState::Review | TicketState::Done => {
                // Sudah commit → dinonvalidkan sistem (D23).
                actions.push(PropagationAction::MarkUnfinished {
                    ticket_id: r.ticket_id.clone(),
                    reason: message.clone(),
                });
            }
            TicketState::Cancelled => {}
        }
    }

    // Lapis dinamis (read-edge): reader yang versinya basi → notice informasional.
    for r in readers {
        if r.reader_ticket == changed_ticket {
            continue; // tiket yang berubah sendiri tidak dinotice
        }
        if r.last_version >= new_version {
            continue;
        }
        // Hindari notice ganda bila sudah dinotice via ref deklaratif.
        let already = refs.iter().any(|rf| rf.ticket_id == r.reader_ticket);
        if !already {
            actions.push(PropagationAction::Notify {
                ticket_id: r.reader_ticket.clone(),
                kind: NoticeKind::PlanChanged,
                message: format!(
                    "informasional: tiket {changed_ticket} '{changed_symbol}' kini v{new_version}"
                ),
            });
        }
    }

    actions
}

// ---------------------------------------------------------------- anti-livelock (D24)

/// Kesalahan budget kontrak — dipetakan ke `ERR_CONTRACT_FROZEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetExhausted {
    pub used: u32,
    pub max: u32,
}

impl BudgetExhausted {
    pub fn error_code(&self) -> &'static str {
        "ERR_CONTRACT_FROZEN"
    }

    pub fn message(&self) -> String {
        format!(
            "{}: Mutation budget ({}/{} exhausted). Implement internal logic to satisfy the final signature, or call escalate_to_architect.",
            self.error_code(),
            self.used,
            self.max
        )
    }
}

/// Cek budget mutasi kontrak (D24): habis → Frozen, tolak deterministik.
pub fn check_budget(mutations_used: u32, max: u32) -> Result<(), BudgetExhausted> {
    if mutations_used >= max {
        return Err(BudgetExhausted {
            used: mutations_used,
            max,
        });
    }
    Ok(())
}

/// Satu mutasi kontrak tercatat: tiket yang berubah + tiket pemicu (opsional).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationEvent {
    pub ticket_id: String,
    pub triggered_by: Option<String>,
    pub at_ms: i64,
}

/// Ping-pong detector (D24): pasangan tiket yang saling memicu mutasi
/// bergantian lebih dari `threshold` dalam `window_ms` → dibekukan.
pub fn detect_ping_pong(
    history: &[MutationEvent],
    window_ms: i64,
    threshold: u32,
) -> Option<(String, String)> {
    // hitung pasangan dua arah (A dipicu B) dan (B dipicu A) dalam window terbaru.
    let latest = history.iter().map(|h| h.at_ms).max()?;
    let cutoff = latest - window_ms;
    let mut pair_counts: std::collections::HashMap<(String, String), u32> =
        std::collections::HashMap::new();

    for h in history {
        if h.at_ms < cutoff {
            continue;
        }
        if let Some(by) = &h.triggered_by
            && by != &h.ticket_id
        {
            // A dipicu B → kunci (min,max) agar (A,B)==(B,A)
            let key = if h.ticket_id < *by {
                (h.ticket_id.clone(), by.clone())
            } else {
                (by.clone(), h.ticket_id.clone())
            };
            *pair_counts.entry(key).or_insert(0) += 1;
        }
    }

    pair_counts
        .into_iter()
        .filter(|(_, c)| *c > threshold)
        .map(|((a, b), _)| (a, b))
        .next()
}

/// Verifikasi `base_versions` (D24 optimistic locking): bandingkan versi yang
/// diklaim agen dengan versi kontrak aktual. Kembalikan daftar stale —
/// error commit menyertakan ini (structured diff).
pub fn stale_refs(claimed: &HashMapLike, current: &[CurrentContract]) -> Vec<StaleRef> {
    let mut out = Vec::new();
    for c in current {
        // F2a: kontrak berversi per-simbol, jadi baseline juga boleh per-simbol
        // (`ticket::symbol`). Fallback ke key tiket (`{ticket_id → version}`
        // sesuai D24 #2) agar pemanggil lama tetap kompatibel.
        let symbol_key = format!("{}::{}", c.ticket_id, c.symbol);
        let expected = claimed
            .get(&symbol_key)
            .or_else(|| claimed.get(&c.ticket_id));
        match expected {
            // Agen tidak menyertakan baseline → anggap stale agar wajib sadar.
            None => out.push(StaleRef {
                ticket_id: c.ticket_id.clone(),
                symbol: c.symbol.clone(),
                expected_version: None,
                current_version: c.version,
            }),
            Some(base) if base != c.version => out.push(StaleRef {
                ticket_id: c.ticket_id.clone(),
                symbol: c.symbol.clone(),
                expected_version: Some(base),
                current_version: c.version,
            }),
            _ => {}
        }
    }
    out
}

/// Versi kontrak aktual milik tiket target (diisi dari DB pemanggil).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentContract {
    pub ticket_id: String,
    pub symbol: String,
    pub version: u32,
}

/// Map-like minimal agar fungsi murni bisa dites tanpa ketergantungan HashMap import.
pub struct HashMapLike {
    pub entries: Vec<(String, u32)>,
}

impl HashMapLike {
    pub fn new() -> Self {
        HashMapLike {
            entries: Vec::new(),
        }
    }
    pub fn insert(&mut self, k: &str, v: u32) {
        self.entries.push((k.to_string(), v));
    }
    pub fn get(&self, k: &str) -> Option<u32> {
        self.entries
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| *v)
    }
}

impl Default for HashMapLike {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleRef {
    pub ticket_id: String,
    pub symbol: String,
    pub expected_version: Option<u32>,
    pub current_version: u32,
}

impl StaleRef {
    pub fn to_json(&self) -> Value {
        json!({
            "ticket_id": self.ticket_id,
            "symbol": self.symbol,
            "expected_version": self.expected_version,
            "current_version": self.current_version,
        })
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transisi_valid_dan_invalid() {
        // alur normal
        assert!(can_transition(
            TicketState::Open,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Claimed,
            TicketState::InProgress,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::InProgress,
            TicketState::Review,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Review,
            TicketState::Done,
            Actor::Agent
        ));

        // selesai → unfinished hanya sistem
        assert!(can_transition(
            TicketState::Done,
            TicketState::Unfinished,
            Actor::System
        ));
        assert!(!can_transition(
            TicketState::Done,
            TicketState::Unfinished,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Review,
            TicketState::Unfinished,
            Actor::System
        ));
        assert!(system_can_set_unfinished(TicketState::Done));
        assert!(system_can_set_unfinished(TicketState::Review));
        assert!(!system_can_set_unfinished(TicketState::Open));

        // lompatan tidak valid
        assert!(!can_transition(
            TicketState::Open,
            TicketState::Done,
            Actor::Agent
        ));
        assert!(!can_transition(
            TicketState::Open,
            TicketState::Unfinished,
            Actor::System
        ));
        assert!(!can_transition(
            TicketState::Done,
            TicketState::Claimed,
            Actor::Agent
        ));
        // cancelled terminal
        assert!(!can_transition(
            TicketState::Cancelled,
            TicketState::Open,
            Actor::Agent
        ));

        // unfinished bisa dikerjakan lagi
        assert!(can_transition(
            TicketState::Unfinished,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(TicketState::Unfinished.allows_work());
    }

    #[test]
    fn propagasi_ref_dan_reader() {
        let refs = vec![
            RefRow {
                ticket_id: "B".into(),
                ref_ticket_id: "A".into(),
                symbol: "foo".into(),
                baseline_version: 1,
                consumer_state: TicketState::InProgress,
            },
            RefRow {
                ticket_id: "E".into(),
                ref_ticket_id: "A".into(),
                symbol: "foo".into(),
                baseline_version: 1,
                consumer_state: TicketState::Done,
            }, // sudah commit → unfinished
            RefRow {
                ticket_id: "C".into(),
                ref_ticket_id: "A".into(),
                symbol: "foo".into(),
                baseline_version: 3,
                consumer_state: TicketState::InProgress,
            }, // sudah ack terbaru
        ];
        let readers = vec![
            ReadRow {
                reader_ticket: "D".into(),
                read_ticket: "A".into(),
                last_version: 1,
            },
            ReadRow {
                reader_ticket: "B".into(),
                read_ticket: "A".into(),
                last_version: 1,
            }, // sudah dinotice via ref — tidak digandakan
        ];

        let actions = plan_propagation("A", "foo", 3, &refs, &readers);

        let b = actions.iter().find(|a| match a {
            PropagationAction::Notify { ticket_id, .. } => ticket_id == "B",
            _ => false,
        });
        assert!(b.is_some(), "B (ref deklaratif basi) harus dinotice");

        let d = actions.iter().find(|a| match a {
            PropagationAction::Notify { ticket_id, .. } => ticket_id == "D",
            _ => false,
        });
        assert!(
            d.is_some(),
            "D (read-edge basi) harus dinotice informasional"
        );

        let e = actions.iter().find(|a| match a {
            PropagationAction::MarkUnfinished { ticket_id, .. } => ticket_id == "E",
            _ => false,
        });
        assert!(
            e.is_some(),
            "E (sudah commit) harus ditandai unfinished oleh sistem"
        );

        assert!(
            actions.iter().all(|a| match a {
                PropagationAction::Notify { ticket_id, .. } => ticket_id != "C",
                _ => true,
            }),
            "C sudah ack v3 — tidak perlu notice"
        );
        assert!(
            actions.iter().all(|a| match a {
                PropagationAction::Notify { ticket_id, .. } => ticket_id != "A",
                _ => true,
            }),
            "self-ref tidak dinotice"
        );
    }

    #[test]
    fn budget_habis_deterministik() {
        assert!(check_budget(0, 2).is_ok());
        assert!(check_budget(1, 2).is_ok());
        let err = check_budget(2, 2).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CONTRACT_FROZEN");
        assert!(err.message().contains("2/2"));
        assert!(err.message().contains("escalate_to_architect"));
    }

    #[test]
    fn ping_pong_terdeteksi_dan_tidak_false_positive() {
        let history = vec![
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 1000,
            },
            MutationEvent {
                ticket_id: "B".into(),
                triggered_by: Some("A".into()),
                at_ms: 2000,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 3000,
            },
            MutationEvent {
                ticket_id: "B".into(),
                triggered_by: Some("A".into()),
                at_ms: 4000,
            },
        ];
        let pair = detect_ping_pong(&history, 10_000, 3);
        assert_eq!(pair, Some(("A".to_string(), "B".to_string())));

        // di bawah threshold → tidak ada
        let short = vec![
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 1000,
            },
            MutationEvent {
                ticket_id: "B".into(),
                triggered_by: Some("A".into()),
                at_ms: 2000,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 3000,
            },
        ];
        assert_eq!(detect_ping_pong(&short, 10_000, 3), None);

        // di luar jendela → tidak dihitung
        let old = vec![
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 1000,
            },
            MutationEvent {
                ticket_id: "B".into(),
                triggered_by: Some("A".into()),
                at_ms: 1100,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 1200,
            },
            MutationEvent {
                ticket_id: "B".into(),
                triggered_by: Some("A".into()),
                at_ms: 9000,
            },
        ];
        assert_eq!(detect_ping_pong(&old, 1000, 3), None);
    }

    #[test]
    fn stale_refs_deteksi() {
        let current = vec![
            CurrentContract {
                ticket_id: "A".into(),
                symbol: "foo".into(),
                version: 3,
            },
            CurrentContract {
                ticket_id: "B".into(),
                symbol: "bar".into(),
                version: 1,
            },
        ];

        // base cocok → tidak stale
        let mut bases = HashMapLike::new();
        bases.insert("A", 3);
        bases.insert("B", 1);
        assert!(stale_refs(&bases, &current).is_empty());

        // base basi → stale dengan versi terbaru
        let mut bases = HashMapLike::new();
        bases.insert("A", 1);
        bases.insert("B", 1);
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].ticket_id, "A");
        assert_eq!(stale[0].current_version, 3);
        assert_eq!(stale[0].expected_version, Some(1));

        // tidak menyertakan baseline sama sekali → dianggap stale
        let bases = HashMapLike::new();
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 2);
        assert_eq!(stale[0].expected_version, None);
    }

    #[test]
    fn stale_refs_per_simbol_lebih_presisi() {
        let current = vec![
            CurrentContract {
                ticket_id: "A".into(),
                symbol: "foo".into(),
                version: 3,
            },
            CurrentContract {
                ticket_id: "A".into(),
                symbol: "bar".into(),
                version: 1,
            },
        ];

        // baseline per-simbol: foo cocok, bar tidak disertakan → hanya bar stale.
        let mut bases = HashMapLike::new();
        bases.insert("A::foo", 3);
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].symbol, "bar");
        assert_eq!(stale[0].expected_version, None);

        // baseline per-simbol lengkap → bersih.
        let mut bases = HashMapLike::new();
        bases.insert("A::foo", 3);
        bases.insert("A::bar", 1);
        assert!(stale_refs(&bases, &current).is_empty());
    }
}
