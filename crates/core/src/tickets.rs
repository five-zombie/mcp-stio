//! Ticket domain: state machine, live plan (D23), anti-livelock (D24).
//!
//! All rules are pure (no I/O) so they can be tested deterministically; SQL
//! execution lives in `storage`, tool orchestration lives in `server`.

use serde_json::{Value, json};

// ---------------------------------------------------------------- state

/// Hard lifetime limit for a `virtual:write` session (`buffer.open`): max 3 minutes (D28).
/// Default virtual editor session lease TTL: 10 minutes (AUD-17).
pub const DEFAULT_VIRTUAL_SESSION_TTL_MS: i64 = 600_000;
/// Maximum virtual editor session lease TTL: 30 minutes (AUD-17).
pub const MAX_VIRTUAL_SESSION_TTL_MS: i64 = 1_800_000;

/// Lead Planner review window before an `emergency`-urgency request auto-escalates: 3 minutes (I2-C.4).
pub const EMERGENCY_REVIEW_WINDOW_MS: i64 = 180_000;

/// Grace hold window after a claim lease expires before final release/pending (I2-C.3).
pub const CLAIM_HOLD_GRACE_MS: i64 = 180_000;

/// Maximum additional time an AI may request when extending a held/active claim: 10 minutes (I2-C.3).
pub const MAX_CLAIM_EXTEND_MS: i64 = 600_000;

/// Maximum number of claim time extensions allowed per claim by a worker: 1 (I2-C.3).
pub const MAX_CLAIM_EXTEND_COUNT: i64 = 1;

/// Maximum active `emergency` tickets (pending escalation or escalated) per creator session (D40).
pub const MAX_ACTIVE_EMERGENCY_PER_SESSION: u32 = 5;

/// Maximum active `emergency` `refactor` tickets per creator session within the global ceiling
/// (`AUD-D40-08` / `T-D40.9`).
pub const MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION: u32 = 2;

/// Canonical `pending_reason` when a ticket and its virtual buffers are frozen awaiting
/// human commit parity review in the Control Plane Dashboard (`F44` / `T-44.4`).
pub const PENDING_REASON_PARITY_REVIEW: &str = "awaiting human commit parity review";

/// Returns `true` when `(state, pending_reason)` represents a ticket frozen specifically
/// for human commit parity review (`T-44.4`).
pub fn is_pending_parity_review(state: &str, pending_reason: &str) -> bool {
    state == TicketState::Pending.as_str() && pending_reason == PENDING_REASON_PARITY_REVIEW
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestUrgency {
    Normal,
    Emergency,
}

impl RequestUrgency {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestUrgency::Normal => "normal",
            RequestUrgency::Emergency => "emergency",
        }
    }

    pub fn parse(raw: &str) -> Option<RequestUrgency> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(RequestUrgency::Normal),
            "emergency" => Some(RequestUrgency::Emergency),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    Open,
    Requested,
    UnderReview,
    Emergency,
    Claimed,
    InProgress,
    Review,
    Blocked,
    Pending,
    Done,
    Cancelled,
    Unfinished,
}

impl TicketState {
    pub fn as_str(self) -> &'static str {
        match self {
            TicketState::Open => "open",
            TicketState::Requested => "requested",
            TicketState::UnderReview => "under_review",
            TicketState::Emergency => "emergency",
            TicketState::Claimed => "claimed",
            TicketState::InProgress => "in_progress",
            TicketState::Review => "review",
            TicketState::Blocked => "blocked",
            TicketState::Pending => "pending",
            TicketState::Done => "done",
            TicketState::Cancelled => "cancelled",
            TicketState::Unfinished => "unfinished",
        }
    }

    pub fn parse(s: &str) -> Option<TicketState> {
        Some(match s {
            "open" => TicketState::Open,
            "requested" => TicketState::Requested,
            "under_review" => TicketState::UnderReview,
            "emergency" => TicketState::Emergency,
            "claimed" => TicketState::Claimed,
            "in_progress" => TicketState::InProgress,
            "review" => TicketState::Review,
            "blocked" => TicketState::Blocked,
            "pending" => TicketState::Pending,
            "done" => TicketState::Done,
            "cancelled" => TicketState::Cancelled,
            "unfinished" => TicketState::Unfinished,
            _ => return None,
        })
    }

    /// States that allow work (edit/commit).
    pub fn allows_work(self) -> bool {
        matches!(
            self,
            TicketState::Claimed | TicketState::InProgress | TicketState::Unfinished
        )
    }
}

/// Who triggers the transition — `unfinished`, automatic `pending`, and lease-expiry are system-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Agent,
    System,
    User,
}

/// Valid transition table (D23 & D28): `unfinished` and automatic entry to `pending` are system-only.
pub fn can_transition(from: TicketState, to: TicketState, actor: Actor) -> bool {
    use TicketState::*;
    match (from, to) {
        (Open, Claimed)
        | (Open, Blocked)
        | (Open, Cancelled)
        | (Claimed, InProgress)
        | (Claimed, Open) // release / lease expired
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
        | (Blocked, Cancelled)
        | (Pending, Claimed)
        | (Pending, InProgress)
        | (Pending, Open)
        | (Pending, Cancelled)
        // Worker bug request & emergency lifecycle (D40 / I2-C.4).
        | (Requested, Open)
        | (Requested, UnderReview)
        | (Requested, Cancelled)
        | (UnderReview, Requested)
        | (UnderReview, Open)
        | (UnderReview, Cancelled)
        | (Emergency, Claimed)
        | (Emergency, Open)
        | (Emergency, Cancelled) => true,
        // Automatic promotion to `emergency` by system janitor after 3-minute review window (never from `under_review`).
        (Requested, Emergency) => actor == Actor::System,
        // Automatic `pending` when a virtual session expires, on reference cascade (D28),
        // or when Commit Parity Gate escalates to human review (`F44` / `T-44.4`).
        (Open, Pending)
        | (Claimed, Pending)
        | (InProgress, Pending)
        | (Unfinished, Pending)
        | (Blocked, Pending) => actor == Actor::System,
        // Operator verification-gate override may complete an active ticket directly (T-32.2).
        (InProgress, Done) | (Claimed, Done) | (Unfinished, Done) => actor == Actor::User,
        // `unfinished` only by the system, and only from an already-committed ticket (D23).
        (Review, Unfinished) | (Done, Unfinished) => actor == Actor::System,
        _ => false,
    }
}

/// The system (propagation/janitor) may set `unfinished` from review/done.
pub fn system_can_set_unfinished(from: TicketState) -> bool {
    matches!(from, TicketState::Review | TicketState::Done)
}

// ---------------------------------------------------------------- contracts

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
    /// Consumer ticket state at propagation time — determines Notify vs MarkUnfinished.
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
    OperatorNote,
    TicketRequested,
    TicketEmergency,
    TicketRequestRejected,
}

impl NoticeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NoticeKind::PlanChanged => "plan_changed",
            NoticeKind::StaleRef => "stale_ref",
            NoticeKind::UnfinishedSet => "unfinished_set",
            NoticeKind::ConflictEscalation => "conflict_escalation",
            NoticeKind::OperatorNote => "operator_note",
            NoticeKind::TicketRequested => "ticket_requested",
            NoticeKind::TicketEmergency => "ticket_emergency",
            NoticeKind::TicketRequestRejected => "ticket_request_rejected",
        }
    }
}

/// Operator *early-action* note category (D27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteCategory {
    ScopeWrong,
    RuleWrong,
    EarlyAction,
    General,
}

impl NoteCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            NoteCategory::ScopeWrong => "scope_wrong",
            NoteCategory::RuleWrong => "rule_wrong",
            NoteCategory::EarlyAction => "early_action",
            NoteCategory::General => "general",
        }
    }

    pub fn parse(s: &str) -> Option<NoteCategory> {
        Some(match s {
            "scope_wrong" => NoteCategory::ScopeWrong,
            "rule_wrong" => NoteCategory::RuleWrong,
            "early_action" => NoteCategory::EarlyAction,
            "general" => NoteCategory::General,
            _ => return None,
        })
    }
}

/// One propagation action from a pure decision (executed by the caller).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropagationAction {
    /// Ticket is being worked on / open → notice.
    Notify {
        ticket_id: String,
        kind: NoticeKind,
        message: String,
    },
    /// Ticket already committed (review/done) → `unfinished` + reason.
    MarkUnfinished { ticket_id: String, reason: String },
}

/// Pure propagation decision (D23): who must be notified/marked
/// when a contract `changed` (in ticket `changed_ticket`) changes version.
pub fn plan_propagation(
    changed_ticket: &str,
    changed_symbol: &str,
    new_version: u32,
    refs: &[RefRow],
    readers: &[ReadRow],
) -> Vec<PropagationAction> {
    let message = format!(
        "reference changed: ticket {changed_ticket} '{changed_symbol}' is now v{new_version}; re-read the plan and adjust"
    );
    let mut actions = Vec::new();

    // Declarative layer: formal consumers — notice required; committed ones → unfinished.
    for r in refs {
        if r.ticket_id == changed_ticket {
            continue; // the changed ticket itself is not notified
        }
        if r.ref_ticket_id != changed_ticket || r.symbol != changed_symbol {
            continue; // only consumers of the changed symbol
        }
        if r.baseline_version >= new_version {
            continue; // already acked the latest version
        }
        match r.consumer_state {
            TicketState::Claimed
            | TicketState::InProgress
            | TicketState::Open
            | TicketState::Requested
            | TicketState::UnderReview
            | TicketState::Emergency
            | TicketState::Blocked
            | TicketState::Pending
            | TicketState::Unfinished => {
                actions.push(PropagationAction::Notify {
                    ticket_id: r.ticket_id.clone(),
                    kind: NoticeKind::PlanChanged,
                    message: message.clone(),
                });
            }
            TicketState::Review | TicketState::Done => {
                // Already committed → invalidated by the system (D23).
                actions.push(PropagationAction::MarkUnfinished {
                    ticket_id: r.ticket_id.clone(),
                    reason: message.clone(),
                });
            }
            TicketState::Cancelled => {}
        }
    }

    // Dynamic layer (read-edge): readers on a stale version → informational notice.
    for r in readers {
        if r.reader_ticket == changed_ticket {
            continue; // the changed ticket itself is not notified
        }
        if r.last_version >= new_version {
            continue;
        }
        // Avoid duplicate notice only if already covered by a declarative ref on the same (ticket, symbol).
        let already = refs.iter().any(|rf| {
            rf.ticket_id == r.reader_ticket
                && rf.ref_ticket_id == changed_ticket
                && rf.symbol == changed_symbol
        });
        if !already {
            actions.push(PropagationAction::Notify {
                ticket_id: r.reader_ticket.clone(),
                kind: NoticeKind::PlanChanged,
                message: format!(
                    "informational: ticket {changed_ticket} '{changed_symbol}' is now v{new_version}"
                ),
            });
        }
    }

    actions
}

// ---------------------------------------------------------------- anti-livelock (D24)

/// Contract budget error — mapped to `ERR_CONTRACT_FROZEN`.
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

/// Check contract mutation budget (D24): exhausted -> Frozen, deterministic rejection.
pub fn check_budget(mutations_used: u32, max: u32) -> Result<(), BudgetExhausted> {
    if mutations_used >= max {
        return Err(BudgetExhausted {
            used: mutations_used,
            max,
        });
    }
    Ok(())
}

/// One recorded contract mutation: changed ticket + optional triggering ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationEvent {
    pub ticket_id: String,
    pub triggered_by: Option<String>,
    pub at_ms: i64,
}

/// Ping-pong detector (D24): ticket pairs that trigger each other's mutations
/// in both directions (`A -> B` and `B -> A`) more than `threshold` times within `window_ms` → frozen.
pub fn detect_ping_pong(
    history: &[MutationEvent],
    window_ms: i64,
    threshold: u32,
) -> Option<(String, String)> {
    if window_ms <= 0 {
        return None;
    }
    // Count two-way pairs deterministically (BTreeMap) in the latest window.
    let latest = history.iter().map(|h| h.at_ms).max()?;
    let cutoff = latest.saturating_sub(window_ms);
    let mut pair_counts: std::collections::BTreeMap<(String, String), (u32, u32)> =
        std::collections::BTreeMap::new();

    for h in history {
        if h.at_ms < cutoff {
            continue;
        }
        if let Some(by) = &h.triggered_by
            && by != &h.ticket_id
        {
            // Normalize key to (min, max) and track each direction separately.
            if h.ticket_id < *by {
                let entry = pair_counts
                    .entry((h.ticket_id.clone(), by.clone()))
                    .or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
            } else {
                let entry = pair_counts
                    .entry((by.clone(), h.ticket_id.clone()))
                    .or_insert((0, 0));
                entry.1 = entry.1.saturating_add(1);
            }
        }
    }

    pair_counts
        .into_iter()
        .find(|(_, (ab, ba))| *ab > 0 && *ba > 0 && ab.saturating_add(*ba) > threshold)
        .map(|((a, b), _)| (a, b))
}

/// Verify `base_versions` (D24 optimistic locking): compare agent-claimed versions
/// against actual contract versions. Return the stale list —
/// commit errors include this (structured diff).
pub fn stale_refs(claimed: &HashMapLike, current: &[CurrentContract]) -> Vec<StaleRef> {
    let mut out = Vec::new();
    for c in current {
        // F2a: contracts are versioned per symbol, so the baseline may also be per symbol
        // (`ticket::symbol`). Fallback to the ticket key (`{ticket_id → version}`
        // per D24 #2) so old callers stay compatible.
        let symbol_key = format!("{}::{}", c.ticket_id, c.symbol);
        let expected = claimed
            .get(&symbol_key)
            .or_else(|| claimed.get(&c.ticket_id));
        match expected {
            // Agent does not include a baseline → treat as stale to force awareness.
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

/// Actual contract version of the target ticket (filled from the caller's DB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentContract {
    pub ticket_id: String,
    pub symbol: String,
    pub version: u32,
}

/// Minimal map-like so pure functions can be tested without importing HashMap.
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

// ---------------------------------------------------------------- manifest (D31 / Fase 11)

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TicketCategory {
    Feature,
    Refactor,
    Bugfix,
    Cleanup,
}

impl TicketCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            TicketCategory::Feature => "feature",
            TicketCategory::Refactor => "refactor",
            TicketCategory::Bugfix => "bugfix",
            TicketCategory::Cleanup => "cleanup",
        }
    }

    pub fn parse(raw: &str) -> Option<TicketCategory> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "feature" => Some(TicketCategory::Feature),
            "refactor" => Some(TicketCategory::Refactor),
            "bugfix" => Some(TicketCategory::Bugfix),
            "cleanup" => Some(TicketCategory::Cleanup),
            _ => None,
        }
    }
}

/// Format the `pending_reason` stored on a `blocked_ticket_id` parked while a blocking
/// `bugfix` or `refactor` ticket runs (`D40` / `AUD-D40-02`).
/// Legacy untyped tickets default to `"bugfix"`.
pub fn paused_for_blocker_reason(
    blocker_ticket_type: Option<&str>,
    blocker_ticket_id: &str,
) -> String {
    let kind = match blocker_ticket_type.and_then(TicketCategory::parse) {
        Some(TicketCategory::Refactor) => TicketCategory::Refactor.as_str(),
        _ => TicketCategory::Bugfix.as_str(),
    };
    format!("paused for {kind} {blocker_ticket_id}")
}

/// Returns `true` when `pending_reason` marks a ticket parked for `blocker_ticket_id`
/// under either `"bugfix"` or `"refactor"` (`D40` / `AUD-D40-02`).
pub fn is_paused_for_blocker(pending_reason: &str, blocker_ticket_id: &str) -> bool {
    pending_reason
        == paused_for_blocker_reason(Some(TicketCategory::Bugfix.as_str()), blocker_ticket_id)
        || pending_reason
            == paused_for_blocker_reason(Some(TicketCategory::Refactor.as_str()), blocker_ticket_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileOp {
    Create,
    Update,
    Delete,
}

impl FileOp {
    pub fn as_str(self) -> &'static str {
        match self {
            FileOp::Create => "create",
            FileOp::Update => "update",
            FileOp::Delete => "delete",
        }
    }

    pub fn parse(raw: &str) -> Option<FileOp> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "create" => Some(FileOp::Create),
            "update" => Some(FileOp::Update),
            "delete" => Some(FileOp::Delete),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileTarget {
    pub op: FileOp,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    EmptyFiles,
    InvalidTicketType(String),
    InvalidFilesPayload(String),
    InvalidPath(String),
    InvalidSymbol(String),
    DuplicateTarget {
        path: String,
        symbol: Option<String>,
    },
    ConflictingFileOps {
        path: String,
        reason: String,
    },
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::EmptyFiles => {
                write!(
                    f,
                    "files manifest must contain at least one FileTarget entry"
                )
            }
            ManifestError::InvalidTicketType(t) => write!(
                f,
                "invalid ticket_type '{t}': must be one of feature, refactor, bugfix, cleanup"
            ),
            ManifestError::InvalidFilesPayload(m) => write!(f, "invalid files payload: {m}"),
            ManifestError::InvalidPath(m) => write!(f, "invalid target path: {m}"),
            ManifestError::InvalidSymbol(m) => write!(f, "invalid target symbol: {m}"),
            ManifestError::DuplicateTarget { path, symbol } => match symbol {
                Some(s) => write!(f, "duplicate file target '{path}#{s}' in files manifest"),
                None => write!(f, "duplicate file target '{path}' in files manifest"),
            },
            ManifestError::ConflictingFileOps { path, reason } => {
                write!(f, "conflicting operations on '{path}': {reason}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

pub fn normalize_manifest_path(raw: &str) -> Result<String, ManifestError> {
    let unified = raw.trim().replace('\\', "/");
    let trimmed = unified.trim_start_matches("./");
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ManifestError::InvalidPath("path must not be empty".into()));
    }
    if trimmed.starts_with('/') {
        return Err(ManifestError::InvalidPath(format!(
            "'{raw}' must be relative to project root"
        )));
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        return Err(ManifestError::InvalidPath(
            "path must point to a file".into(),
        ));
    }
    for seg in clean.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ManifestError::InvalidPath(format!(
                "'{raw}' contains disallowed path segment"
            )));
        }
    }
    Ok(clean.to_string())
}

fn normalize_manifest_symbol(raw: Option<String>) -> Result<Option<String>, ManifestError> {
    match raw {
        None => Ok(None),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.contains('\0') || trimmed.len() > 256 {
                Err(ManifestError::InvalidSymbol(
                    "symbol name must be 1..=256 non-NUL characters".into(),
                ))
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

/// Parse and validate `ticket_type` + `files` (or backward-compatible `scope: ["path"]`).
pub fn parse_and_normalize_manifest(
    raw_ticket_type: Option<&str>,
    files_val: Option<&Value>,
    scope_val: Option<&Value>,
) -> Result<(Option<TicketCategory>, Vec<FileTarget>), ManifestError> {
    let category = match raw_ticket_type {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(
            TicketCategory::parse(raw)
                .ok_or_else(|| ManifestError::InvalidTicketType(raw.trim().to_string()))?,
        ),
    };

    if let Some(fv) = files_val.filter(|v| !v.is_null()) {
        let raw_targets = serde_json::from_value::<Vec<FileTarget>>(fv.clone())
            .map_err(|e| ManifestError::InvalidFilesPayload(e.to_string()))?;
        return validate_file_targets(raw_targets).map(|targets| (category, targets));
    }

    if let Some(sv) = scope_val.filter(|v| !v.is_null()) {
        let paths: Vec<String> = match sv {
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            Value::String(s) => serde_json::from_str::<Vec<String>>(s)
                .map_err(|e| ManifestError::InvalidFilesPayload(e.to_string()))?
                .into_iter()
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect(),
            _ => {
                return Err(ManifestError::InvalidFilesPayload(
                    "scope must be an array of paths".into(),
                ));
            }
        };
        let raw_targets: Vec<FileTarget> = paths
            .into_iter()
            .map(|path| FileTarget {
                op: FileOp::Update,
                path,
                symbol: None,
            })
            .collect();
        return validate_file_targets(raw_targets).map(|targets| (category, targets));
    }

    Ok((category, Vec::new()))
}

/// Validate and normalize a list of `FileTarget` entries (rules from D31):
/// - Must be non-empty
/// - Paths must be valid normalized relative paths
/// - `op: "create"` forbids `symbol`
/// - Duplicate `(path, symbol)` entries are rejected
/// - Conflicting ops on the same `path` (e.g. `create` + `update`/`delete`, or file-level lock + symbol-level lock) are rejected.
pub fn validate_file_targets(targets: Vec<FileTarget>) -> Result<Vec<FileTarget>, ManifestError> {
    if targets.is_empty() {
        return Err(ManifestError::EmptyFiles);
    }

    let mut normalized = Vec::with_capacity(targets.len());
    let mut seen_pairs: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    let mut per_path: std::collections::HashMap<String, Vec<(FileOp, Option<String>)>> =
        std::collections::HashMap::new();

    for t in targets {
        let path = normalize_manifest_path(&t.path)?;
        let symbol = normalize_manifest_symbol(t.symbol)?;
        if t.op == FileOp::Create && symbol.is_some() {
            return Err(ManifestError::InvalidSymbol(format!(
                "op 'create' on '{path}' must not specify a symbol"
            )));
        }
        let sym_key = symbol.clone().unwrap_or_default();
        if let Some(existing_ops) = per_path.get(&path) {
            if t.op == FileOp::Create || existing_ops.iter().any(|(op, _)| *op == FileOp::Create) {
                return Err(ManifestError::ConflictingFileOps {
                    path,
                    reason: "op 'create' cannot be combined with other operations on the same file"
                        .into(),
                });
            }
            if (t.op == FileOp::Delete && symbol.is_none())
                || existing_ops
                    .iter()
                    .any(|(op, sym)| *op == FileOp::Delete && sym.is_none())
            {
                return Err(ManifestError::ConflictingFileOps {
                    path,
                    reason: "whole-file 'delete' cannot be combined with other operations on the same file"
                        .into(),
                });
            }
        }
        if !seen_pairs.insert((path.clone(), sym_key)) {
            return Err(ManifestError::DuplicateTarget { path, symbol });
        }
        per_path
            .entry(path.clone())
            .or_default()
            .push((t.op, symbol.clone()));
        normalized.push(FileTarget {
            op: t.op,
            path,
            symbol,
        });
    }

    for (path, entries) in &per_path {
        let has_create = entries.iter().any(|(op, _)| *op == FileOp::Create);
        let has_file_delete = entries
            .iter()
            .any(|(op, sym)| *op == FileOp::Delete && sym.is_none());
        let has_file_lock = entries.iter().any(|(_, sym)| sym.is_none());
        let has_symbol_lock = entries.iter().any(|(_, sym)| sym.is_some());

        if has_create && entries.len() > 1 {
            return Err(ManifestError::ConflictingFileOps {
                path: path.clone(),
                reason: "op 'create' cannot be combined with other operations on the same file"
                    .into(),
            });
        }
        if has_file_delete && entries.len() > 1 {
            return Err(ManifestError::ConflictingFileOps {
                path: path.clone(),
                reason:
                    "whole-file 'delete' cannot be combined with other operations on the same file"
                        .into(),
            });
        }
        if has_file_lock && has_symbol_lock {
            return Err(ManifestError::ConflictingFileOps {
                path: path.clone(),
                reason: "cannot mix whole-file lock (symbol: null) and symbol-level lock on the same file"
                    .into(),
            });
        }
    }

    Ok(normalized)
}

/// Unique ordered list of file paths derived from `files` manifest (for backward-compatible `scope_json`).
pub fn scope_paths_from_manifest(files: &[FileTarget]) -> Vec<String> {
    let mut out = Vec::new();
    for f in files {
        if !out.contains(&f.path) {
            out.push(f.path.clone());
        }
    }
    out
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_transition() {
        // normal flow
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

        // done → unfinished only by the system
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

        // invalid transition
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

        // unfinished can be worked on again
        assert!(can_transition(
            TicketState::Unfinished,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(TicketState::Unfinished.allows_work());

        // pending is only set by the system, rejects direct work, and can be resumed/opened/cancelled
        assert_eq!(DEFAULT_VIRTUAL_SESSION_TTL_MS, 600_000);
        assert_eq!(MAX_VIRTUAL_SESSION_TTL_MS, 1_800_000);
        assert_eq!(TicketState::parse("pending"), Some(TicketState::Pending));
        assert_eq!(TicketState::Pending.as_str(), "pending");
        assert!(!TicketState::Pending.allows_work());
        assert!(can_transition(
            TicketState::InProgress,
            TicketState::Pending,
            Actor::System
        ));
        assert!(!can_transition(
            TicketState::InProgress,
            TicketState::Pending,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Pending,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Pending,
            TicketState::Open,
            Actor::Agent
        ));
        assert_eq!(NoticeKind::OperatorNote.as_str(), "operator_note");
        assert_eq!(
            NoteCategory::parse("early_action"),
            Some(NoteCategory::EarlyAction)
        );
        assert_eq!(NoteCategory::ScopeWrong.as_str(), "scope_wrong");
    }

    #[test]
    fn ref_propagation_and_reader() {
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
            }, // already committed → unfinished
            RefRow {
                ticket_id: "C".into(),
                ref_ticket_id: "A".into(),
                symbol: "foo".into(),
                baseline_version: 3,
                consumer_state: TicketState::InProgress,
            }, // already acked the latest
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
            }, // already noticed via ref — not duplicated
        ];

        let actions = plan_propagation("A", "foo", 3, &refs, &readers);

        let b = actions.iter().find(|a| match a {
            PropagationAction::Notify { ticket_id, .. } => ticket_id == "B",
            _ => false,
        });
        assert!(b.is_some(), "B (stale declarative ref) must be noticed");

        let d = actions.iter().find(|a| match a {
            PropagationAction::Notify { ticket_id, .. } => ticket_id == "D",
            _ => false,
        });
        assert!(
            d.is_some(),
            "D (stale read-edge) must be noticed as informational"
        );

        let e = actions.iter().find(|a| match a {
            PropagationAction::MarkUnfinished { ticket_id, .. } => ticket_id == "E",
            _ => false,
        });
        assert!(
            e.is_some(),
            "E (already committed) must be marked unfinished by the system"
        );

        assert!(
            actions.iter().all(|a| match a {
                PropagationAction::Notify { ticket_id, .. } => ticket_id != "C",
                _ => true,
            }),
            "C already acked v3 — no notice needed"
        );
        assert!(
            actions.iter().all(|a| match a {
                PropagationAction::Notify { ticket_id, .. } => ticket_id != "A",
                _ => true,
            }),
            "self-ref not noticed"
        );
    }

    #[test]
    fn budget_exhausted_deterministic() {
        assert!(check_budget(0, 2).is_ok());
        assert!(check_budget(1, 2).is_ok());
        let err = check_budget(2, 2).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CONTRACT_FROZEN");
        assert!(err.message().contains("2/2"));
        assert!(err.message().contains("escalate_to_architect"));
    }

    #[test]
    fn ping_pong_detected_and_no_false_positive() {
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

        // below threshold → none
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

        // outside the window → not counted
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

        // One-way cascade (A triggered by B only, never B by A) is not two-way ping-pong (AUD-T4-04)
        let one_way = vec![
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 1000,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 2000,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 3000,
            },
            MutationEvent {
                ticket_id: "A".into(),
                triggered_by: Some("B".into()),
                at_ms: 4000,
            },
        ];
        assert_eq!(detect_ping_pong(&one_way, 10_000, 3), None);
        assert_eq!(detect_ping_pong(&history, 0, 3), None);
        assert_eq!(detect_ping_pong(&history, -100, 3), None);
    }

    #[test]
    fn aud_t4_05_read_edge_not_suppressed_by_unrelated_declarative_ref() {
        let refs = vec![RefRow {
            ticket_id: "D".into(),
            ref_ticket_id: "OTHER".into(),
            symbol: "other_fn".into(),
            baseline_version: 1,
            consumer_state: TicketState::InProgress,
        }];
        let readers = vec![ReadRow {
            reader_ticket: "D".into(),
            read_ticket: "A".into(),
            last_version: 1,
        }];
        let actions = plan_propagation("A", "foo", 2, &refs, &readers);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            &actions[0],
            PropagationAction::Notify { ticket_id, .. } if ticket_id == "D"
        ));
    }

    #[test]
    fn stale_refs_detected() {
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

        // base matches → not stale
        let mut bases = HashMapLike::new();
        bases.insert("A", 3);
        bases.insert("B", 1);
        assert!(stale_refs(&bases, &current).is_empty());

        // stale base → stale with the latest version
        let mut bases = HashMapLike::new();
        bases.insert("A", 1);
        bases.insert("B", 1);
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].ticket_id, "A");
        assert_eq!(stale[0].current_version, 3);
        assert_eq!(stale[0].expected_version, Some(1));

        // no baseline included at all → treated as stale
        let bases = HashMapLike::new();
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 2);
        assert_eq!(stale[0].expected_version, None);
    }

    #[test]
    fn stale_refs_per_symbol_more_precise() {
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

        // per-symbol baseline: foo matches, bar not included → only bar is stale.
        let mut bases = HashMapLike::new();
        bases.insert("A::foo", 3);
        let stale = stale_refs(&bases, &current);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].symbol, "bar");
        assert_eq!(stale[0].expected_version, None);

        // complete per-symbol baseline → clean.
        let mut bases = HashMapLike::new();
        bases.insert("A::foo", 3);
        bases.insert("A::bar", 1);
        assert!(stale_refs(&bases, &current).is_empty());
    }

    #[test]
    fn f11_manifest_validation_and_scope_backcompat() {
        // Backward-compatible scope: ["path"] -> FileOp::Update without symbol
        let scope_val = json!(["src/lib.rs", "./src/router.rs"]);
        let (cat, targets) =
            parse_and_normalize_manifest(Some("refactor"), None, Some(&scope_val)).unwrap();
        assert_eq!(cat, Some(TicketCategory::Refactor));
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].op, FileOp::Update);
        assert_eq!(targets[0].path, "src/lib.rs");
        assert_eq!(targets[0].symbol, None);
        assert_eq!(targets[1].path, "src/router.rs");

        // Explicit files array with create + symbol update + delete
        let files_val = json!([
            { "op": "create", "path": "src/auth/jwt.rs" },
            { "op": "update", "path": "src/router.rs", "symbol": "register_routes" },
            { "op": "delete", "path": "src/legacy/old_auth.rs" }
        ]);
        let (cat2, targets2) =
            parse_and_normalize_manifest(Some("feature"), Some(&files_val), None).unwrap();
        assert_eq!(cat2, Some(TicketCategory::Feature));
        assert_eq!(targets2.len(), 3);
        assert_eq!(targets2[0].op, FileOp::Create);
        assert_eq!(targets2[1].symbol.as_deref(), Some("register_routes"));
        assert_eq!(targets2[2].op, FileOp::Delete);

        // Empty files array rejected
        assert!(matches!(
            parse_and_normalize_manifest(None, Some(&json!([])), None),
            Err(ManifestError::EmptyFiles)
        ));

        // Create with symbol rejected
        assert!(matches!(
            parse_and_normalize_manifest(
                None,
                Some(&json!([{ "op": "create", "path": "src/a.rs", "symbol": "foo" }])),
                None
            ),
            Err(ManifestError::InvalidSymbol(_))
        ));

        // Duplicate (path, symbol) rejected
        assert!(matches!(
            parse_and_normalize_manifest(
                None,
                Some(&json!([
                    { "op": "update", "path": "src/a.rs", "symbol": "foo" },
                    { "op": "update", "path": "src/a.rs", "symbol": "foo" }
                ])),
                None
            ),
            Err(ManifestError::DuplicateTarget { .. })
        ));

        // Mixing whole-file lock and symbol-level lock on same file rejected
        assert!(matches!(
            parse_and_normalize_manifest(
                None,
                Some(&json!([
                    { "op": "update", "path": "src/a.rs" },
                    { "op": "update", "path": "src/a.rs", "symbol": "foo" }
                ])),
                None
            ),
            Err(ManifestError::ConflictingFileOps { .. })
        ));

        // Mixing create and delete on same file rejected
        assert!(matches!(
            parse_and_normalize_manifest(
                None,
                Some(&json!([
                    { "op": "create", "path": "src/a.rs" },
                    { "op": "delete", "path": "src/a.rs" }
                ])),
                None
            ),
            Err(ManifestError::ConflictingFileOps { .. })
        ));
    }

    #[test]
    fn f22_request_and_emergency_state_transitions() {
        assert_eq!(
            RequestUrgency::parse("NORMAL"),
            Some(RequestUrgency::Normal)
        );
        assert_eq!(
            RequestUrgency::parse("emergency"),
            Some(RequestUrgency::Emergency)
        );
        assert_eq!(RequestUrgency::parse("urgent"), None);
        assert_eq!(EMERGENCY_REVIEW_WINDOW_MS, 180_000);
        assert_eq!(MAX_CLAIM_EXTEND_MS, 600_000);
        assert_eq!(MAX_CLAIM_EXTEND_COUNT, 1);
        assert_eq!(MAX_ACTIVE_EMERGENCY_PER_SESSION, 5);

        assert_eq!(
            TicketState::parse("requested"),
            Some(TicketState::Requested)
        );
        assert_eq!(
            TicketState::parse("under_review"),
            Some(TicketState::UnderReview)
        );
        assert_eq!(
            TicketState::parse("emergency"),
            Some(TicketState::Emergency)
        );
        assert!(!TicketState::Requested.allows_work());
        assert!(!TicketState::UnderReview.allows_work());
        assert!(!TicketState::Emergency.allows_work());

        // Requested -> Emergency is system-only; UnderReview -> Emergency is forbidden (timer stopped)
        assert!(can_transition(
            TicketState::Requested,
            TicketState::Emergency,
            Actor::System
        ));
        assert!(!can_transition(
            TicketState::UnderReview,
            TicketState::Emergency,
            Actor::System
        ));
        assert!(can_transition(
            TicketState::Requested,
            TicketState::UnderReview,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::UnderReview,
            TicketState::Open,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::UnderReview,
            TicketState::Cancelled,
            Actor::Agent
        ));
        assert!(!can_transition(
            TicketState::Requested,
            TicketState::Emergency,
            Actor::Agent
        ));

        // Review / claim / cancel transitions
        assert!(can_transition(
            TicketState::Requested,
            TicketState::Open,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Requested,
            TicketState::Cancelled,
            Actor::Agent
        ));
        assert!(!can_transition(
            TicketState::Requested,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Emergency,
            TicketState::Claimed,
            Actor::Agent
        ));
        assert!(can_transition(
            TicketState::Emergency,
            TicketState::Open,
            Actor::Agent
        ));

        // Contract propagation covers Requested and Emergency tickets
        let refs = vec![RefRow {
            ticket_id: "t_req".into(),
            ref_ticket_id: "t_upstream".into(),
            symbol: "foo".into(),
            baseline_version: 1,
            consumer_state: TicketState::Requested,
        }];
        let mut actions = plan_propagation("t_upstream", "foo", 2, &refs, &[]);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            actions.pop(),
            Some(PropagationAction::Notify {
                ticket_id,
                kind: NoticeKind::PlanChanged,
                ..
            }) if ticket_id == "t_req"
        ));
    }

    #[test]
    fn t_d40_2_paused_for_blocker_reason_supports_bugfix_and_refactor() {
        assert_eq!(
            paused_for_blocker_reason(Some("bugfix"), "t_1"),
            "paused for bugfix t_1"
        );
        assert_eq!(
            paused_for_blocker_reason(Some("Refactor"), "t_1"),
            "paused for refactor t_1"
        );
        assert_eq!(
            paused_for_blocker_reason(None, "t_1"),
            "paused for bugfix t_1"
        );

        assert!(is_paused_for_blocker("paused for bugfix t_1", "t_1"));
        assert!(is_paused_for_blocker("paused for refactor t_1", "t_1"));
        assert!(!is_paused_for_blocker("paused for bugfix t_12", "t_1"));
        assert!(!is_paused_for_blocker("paused for refactor t_12", "t_1"));
        assert!(!is_paused_for_blocker("manual block", "t_1"));
    }
}
