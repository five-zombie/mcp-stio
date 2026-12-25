//! Ticket repository (T-1.5) + live plan (D23/T-1.9) + anti-livelock (D24/T-1.10)
//! + tool_calls + audit.
//!
//! All functions take `&Connection`; manual transactions via
//! `BEGIN IMMEDIATE`/`COMMIT` for atomic claims and transitions.
//! Workspace isolation: every query is filtered by `workspace_id`; composite FKs
//! prevent cross-workspace dependency/lock/refs/contracts.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use mcp_studio_core::capability::{
    ClaimRejectionReason, ClaimWindowBehavior, DEFAULT_M_MAX_CLAIM_EXTENDS,
    DEFAULT_S_CLAIM_WINDOW_MS, DerivedModelTier, EffortEstimate, ProviderPolicy, ReasoningEffort,
    TicketRequirements, match_session_to_ticket_with_probe,
};
use mcp_studio_core::reputation::ReputationOutcome;
use mcp_studio_core::ticket_refactor::{
    validate_emergency_refactor_topology, validate_split_source_file_locks,
};
use mcp_studio_core::tickets::{
    Actor, CLAIM_HOLD_GRACE_MS, CurrentContract, EMERGENCY_REVIEW_WINDOW_MS, FileTarget,
    MAX_ACTIVE_EMERGENCY_PER_SESSION, MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION,
    MAX_CLAIM_EXTEND_COUNT, MAX_CLAIM_EXTEND_MS, MAX_VIRTUAL_SESSION_TTL_MS, MutationEvent,
    NoteCategory, NoticeKind, PENDING_REASON_PARITY_REVIEW, PropagationAction, ReadRow, RefRow,
    RequestUrgency, TicketCategory, TicketState, can_transition, is_paused_for_blocker,
    is_pending_parity_review, paused_for_blocker_reason, plan_propagation, stale_refs,
};

mod contracts;
mod escalation;
mod notices_notes;
mod parity_review;
mod refactor_split;
mod requests;
#[cfg(test)]
mod tests;

pub use contracts::*;
pub use escalation::*;
use notices_notes::insert_notice;
pub use notices_notes::*;
pub use parity_review::*;
use refactor_split::apply_deferred_blocked_scope_expansion;
use requests::targets_overlap;
pub use requests::*;

pub type EscalatedEmergency = (String, String, Option<String>);

/// Short ID: prefix + 12 random hex bytes.
pub fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub const DEFAULT_WORKSPACE: &str = "ws-dev-0001";

/// Author marker stored on `ticket_notes` rows written by Commit Parity Gate escalation (`T-44.4`).
pub const PARITY_REVIEW_NOTE_AUTHOR: &str = "system:commit_parity";

#[derive(Debug, Clone)]
pub struct Ticket {
    pub id: String,
    pub workspace_id: String,
    pub plan_id: Option<String>,
    pub milestone: String,
    pub title: String,
    pub description: String,
    pub ticket_type: Option<String>,
    pub state: String,
    pub pending_reason: String,
    pub owner_agent: Option<String>,
    pub mcp_session_id: Option<String>,
    pub created_by_session_id: Option<String>,
    pub request_urgency: String,
    pub request_reason: String,
    pub request_evidence: String,
    pub blocked_ticket_id: Option<String>,
    pub emergency_at: Option<i64>,
    pub escalation_paused_remaining_ms: Option<i64>,
    pub files_json: String,
    pub knowledge_refs_json: String,
    pub claim_expires_at: Option<i64>,
    pub claim_hold_at: Option<i64>,
    pub claim_extended_count: i64,
    pub claim_paused_at: Option<i64>,
    pub priority_session_id: Option<String>,
    pub expires_at: Option<i64>,
    pub plan_version: i64,
    pub contract_mutations: i64,
    pub plan_frozen: bool,
    pub plan_frozen_reason: String,
    pub effort_estimate: String,
    pub min_context: u64,
    pub min_reasoning: String,
    pub provider_policy: String,
    pub expertise_refs_json: String,
    pub env_requirements_json: String,
    pub completion_proof: String,
    pub min_track_record: f64,
    pub selected_model_key: Option<String>,
    pub require_probe: bool,
    pub probe_id: Option<String>,
    pub active_dispute_id: Option<String>,
    pub claimed_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub actual_duration_ms: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Ticket {
    /// Converts stored SQLite requirement columns into the canonical domain struct.
    pub fn requirements(&self) -> TicketRequirements {
        TicketRequirements {
            effort_estimate: EffortEstimate::parse(&self.effort_estimate).unwrap_or_default(),
            min_context: self.min_context,
            min_reasoning: ReasoningEffort::parse(&self.min_reasoning).unwrap_or_default(),
            provider_policy: ProviderPolicy::parse(&self.provider_policy).unwrap_or_default(),
            expertise_refs: serde_json::from_str(&self.expertise_refs_json).unwrap_or_default(),
            env_requirements: serde_json::from_str(&self.env_requirements_json).unwrap_or_default(),
            completion_proof: self.completion_proof.clone(),
            min_track_record: self.min_track_record,
            require_probe: self.require_probe,
            probe_id: self.probe_id.clone(),
        }
    }
}

/// Successful claim outcome including selected model entry and effective window behavior (F37).
#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    pub ticket: Ticket,
    pub selected_model_key: Option<String>,
    pub window_behavior: ClaimWindowBehavior,
    pub derived_tier: DerivedModelTier,
}

#[derive(Debug, Clone)]
pub struct TicketNote {
    pub id: String,
    pub workspace_id: String,
    pub ticket_id: String,
    pub author: String,
    pub category: String,
    pub note: String,
    pub acked_by_agent: Option<String>,
    pub acked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct Contract {
    pub ticket_id: String,
    pub symbol: String,
    pub kind: String,
    pub signature_json: String,
    pub version: i64,
    /// Hash of the public surface from the AST (D24 #3); empty when not yet validated.
    pub public_hash: String,
}

#[derive(Debug, Clone)]
pub struct Notice {
    pub id: String,
    pub ticket_id: String,
    pub from_ticket: String,
    pub symbol: String,
    pub kind: String,
    pub message: String,
    pub state: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub id: String,
    pub workspace_id: String,
    pub ticket_id: Option<String>,
    pub agent_id: Option<String>,
    pub tool_name: String,
    pub state: String,
    pub idempotency_key: Option<String>,
    pub deadline_at: Option<i64>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error_code: Option<String>,
}

#[derive(Debug)]
pub enum TicketError {
    Db(DbError),
    NotFound,
    ClaimBlocked {
        dependency: String,
    },
    InvalidTransition {
        from: String,
        to: String,
    },
    Frozen(String),
    ContractNotFound,
    RefNotFound,
    Duplicate(String),
    EmergencyQuotaExceeded {
        active: u32,
        max: u32,
    },
    EmergencyRefactorQuotaExceeded {
        active: u32,
        max: u32,
    },
    RequestReviewPending {
        emergency_at: Option<i64>,
    },
    CreatorOwnershipLocked(String),
    DuplicateActiveBugfix {
        existing_ticket_id: String,
        state: String,
    },
    ClaimHoldActive {
        ticket_id: String,
    },
    ClaimExtendExhausted,
    InvalidRequest(String),
    DuplicateNotApplied {
        reason: String,
    },
    CapabilityRejected {
        message: String,
        rejections: Vec<ClaimRejectionReason>,
        window_behavior: ClaimWindowBehavior,
    },
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TicketError::Db(e) => write!(f, "{e}"),
            TicketError::NotFound => write!(f, "ticket not found"),
            TicketError::ClaimBlocked { dependency } => {
                write!(
                    f,
                    "ticket is blocked: dependency '{dependency}' is not done"
                )
            }
            TicketError::InvalidTransition { from, to } => {
                write!(f, "invalid transition: {from} → {to}")
            }
            TicketError::Frozen(msg) => write!(f, "{msg}"),
            TicketError::ContractNotFound => write!(f, "contract not found"),
            TicketError::RefNotFound => write!(f, "reference not found"),
            TicketError::Duplicate(m) => write!(f, "{m}"),
            TicketError::EmergencyQuotaExceeded { active, max } => write!(
                f,
                "emergency quota exceeded: session already has {active}/{max} active emergency tickets"
            ),
            TicketError::EmergencyRefactorQuotaExceeded { active, max } => write!(
                f,
                "emergency refactor quota exceeded: session already has {active}/{max} active emergency refactor tickets"
            ),
            TicketError::RequestReviewPending { emergency_at } => match emergency_at {
                Some(ts) => write!(
                    f,
                    "ticket is awaiting lead review (auto-escalates to emergency at {ts})"
                ),
                None => write!(f, "ticket is awaiting lead review"),
            },
            TicketError::CreatorOwnershipLocked(msg) => write!(f, "{msg}"),
            TicketError::DuplicateActiveBugfix {
                existing_ticket_id,
                state,
            } => write!(
                f,
                "duplicate active bugfix/refactor ticket '{existing_ticket_id}' (state='{state}') already covers the same target"
            ),
            TicketError::ClaimHoldActive { ticket_id } => write!(
                f,
                "ticket '{ticket_id}' is on hold after claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) to resume"
            ),
            TicketError::ClaimExtendExhausted => write!(
                f,
                "claim time extension limit reached: a ticket claim can only be extended once"
            ),
            TicketError::InvalidRequest(msg) => write!(f, "{msg}"),
            TicketError::DuplicateNotApplied { reason } => {
                write!(f, "cannot close request as duplicate_resolved: {reason}")
            }
            TicketError::CapabilityRejected { message, .. } => write!(f, "{message}"),
        }
    }
}

fn from_db(e: DbError) -> TicketError {
    TicketError::Db(e)
}

impl From<DbError> for TicketError {
    fn from(e: DbError) -> Self {
        TicketError::Db(e)
    }
}

/// Map rusqlite → DbError for query map/map_err (constraint/busy/other).
fn db_err(e: rusqlite::Error) -> DbError {
    match e {
        rusqlite::Error::SqliteFailure(ef, msg) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => DbError::Constraint,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                DbError::Busy
            }
            _ => DbError::Sql(msg.unwrap_or_else(|| ef.to_string())),
        },
        other => DbError::Sql(other.to_string()),
    }
}

// ---------------------------------------------------------------- basic tickets

pub fn create_ticket(
    conn: &Connection,
    ws: &str,
    title: &str,
    description: &str,
    scope_json: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    create_ticket_with_refs(
        conn,
        ws,
        title,
        description,
        scope_json,
        "[]",
        expires_at,
        now,
    )
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn create_ticket_with_refs(
    conn: &Connection,
    ws: &str,
    title: &str,
    description: &str,
    scope_json: &str,
    knowledge_refs_json: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    let files_json = backfill_files_json_from_scope(scope_json);
    create_ticket_with_manifest(
        conn,
        ws,
        title,
        description,
        None,
        &files_json,
        knowledge_refs_json,
        expires_at,
        now,
    )
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn create_ticket_with_manifest(
    conn: &Connection,
    ws: &str,
    title: &str,
    description: &str,
    ticket_type: Option<TicketCategory>,
    files_json: &str,
    knowledge_refs_json: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    create_ticket_for_plan(
        conn,
        ws,
        None,
        "",
        title,
        description,
        ticket_type,
        files_json,
        knowledge_refs_json,
        expires_at,
        now,
    )
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn create_ticket_with_manifest_and_requirements(
    conn: &Connection,
    ws: &str,
    title: &str,
    description: &str,
    ticket_type: Option<TicketCategory>,
    files_json: &str,
    knowledge_refs_json: &str,
    requirements: &TicketRequirements,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    create_ticket_for_plan_with_requirements(
        conn,
        ws,
        None,
        "",
        title,
        description,
        ticket_type,
        files_json,
        knowledge_refs_json,
        requirements,
        expires_at,
        now,
    )
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn create_ticket_for_plan(
    conn: &Connection,
    ws: &str,
    plan_id: Option<&str>,
    milestone: &str,
    title: &str,
    description: &str,
    ticket_type: Option<TicketCategory>,
    files_json: &str,
    knowledge_refs_json: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    create_ticket_for_plan_with_requirements(
        conn,
        ws,
        plan_id,
        milestone,
        title,
        description,
        ticket_type,
        files_json,
        knowledge_refs_json,
        &TicketRequirements::default(),
        expires_at,
        now,
    )
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn create_ticket_for_plan_with_requirements(
    conn: &Connection,
    ws: &str,
    plan_id: Option<&str>,
    milestone: &str,
    title: &str,
    description: &str,
    ticket_type: Option<TicketCategory>,
    files_json: &str,
    knowledge_refs_json: &str,
    requirements: &TicketRequirements,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    let req = requirements.normalized().map_err(TicketError::Duplicate)?;
    let exp_refs_json = serde_json::to_string(&req.expertise_refs).unwrap_or_else(|_| "[]".into());
    let env_reqs_json =
        serde_json::to_string(&req.env_requirements).unwrap_or_else(|_| "[]".into());
    let id = new_id("t");
    let type_str = ticket_type.map(|t| t.as_str());
    conn.execute(
        "INSERT INTO tickets (id, workspace_id, plan_id, milestone, title, description, ticket_type, state, pending_reason,
             files_json, knowledge_refs_json, effort_estimate, min_context, min_reasoning, provider_policy,
             expertise_refs_json, env_requirements_json, completion_proof, min_track_record, require_probe, probe_id,
             expires_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', '', ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?21)",
        params![
            id,
            ws,
            plan_id,
            milestone,
            title,
            description,
            type_str,
            files_json,
            knowledge_refs_json,
            req.effort_estimate.as_str(),
            req.min_context as i64,
            req.min_reasoning.as_str(),
            req.provider_policy.as_str(),
            exp_refs_json,
            env_reqs_json,
            req.completion_proof,
            req.min_track_record,
            i64::from(req.require_probe),
            req.probe_id,
            expires_at,
            now
        ],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "system",
        None,
        "ticket.create",
        Some(ws),
        Some("ticket"),
        Some(&id),
        &format!(
            r#"{{"title":{},"ticket_type":{},"files":{},"knowledge_refs":{},"effort_estimate":{},"min_context":{},"min_reasoning":{},"provider_policy":{},"min_track_record":{}}}"#,
            serde_json_string(title),
            type_str
                .map(serde_json_string)
                .unwrap_or_else(|| "null".into()),
            files_json,
            knowledge_refs_json,
            serde_json_string(req.effort_estimate.as_str()),
            req.min_context,
            serde_json_string(req.min_reasoning.as_str()),
            serde_json_string(req.provider_policy.as_str()),
            req.min_track_record,
        ),
        now,
    )?;
    get_ticket(conn, ws, &id)?.ok_or(TicketError::NotFound)
}

fn backfill_files_json_from_scope(scope_json: &str) -> String {
    let paths = serde_json::from_str::<Vec<String>>(scope_json).unwrap_or_default();
    let targets: Vec<FileTarget> = paths
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(|path| FileTarget {
            op: mcp_studio_core::tickets::FileOp::Update,
            path,
            symbol: None,
        })
        .collect();
    serde_json::to_string(&targets).unwrap_or_else(|_| "[]".into())
}

fn serde_json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

const TICKET_SELECT_COLS: &str = "id, workspace_id, plan_id, milestone, title, description, ticket_type, state, pending_reason, owner_agent,
                mcp_session_id, created_by_session_id, request_urgency, request_reason, request_evidence,
                blocked_ticket_id, emergency_at, escalation_paused_remaining_ms, files_json, knowledge_refs_json,
                claim_expires_at, claim_hold_at, claim_extended_count, claim_paused_at, priority_session_id, expires_at,
                plan_version, contract_mutations, plan_frozen, plan_frozen_reason,
                effort_estimate, min_context, min_reasoning, provider_policy,
                expertise_refs_json, env_requirements_json, completion_proof,
                min_track_record, selected_model_key, require_probe, probe_id, active_dispute_id,
                claimed_at, completed_at, actual_duration_ms,
                created_at, updated_at";

pub fn get_ticket(conn: &Connection, ws: &str, id: &str) -> Result<Option<Ticket>, TicketError> {
    let sql =
        format!("SELECT {TICKET_SELECT_COLS} FROM tickets WHERE workspace_id = ?1 AND id = ?2");
    conn.query_row(&sql, params![ws, id], row_to_ticket)
        .optional()
        .map_err(|e| from_db(db_err(e)))
}

fn row_to_ticket(row: &rusqlite::Row) -> rusqlite::Result<Ticket> {
    Ok(Ticket {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        plan_id: row.get(2)?,
        milestone: row.get(3)?,
        title: row.get(4)?,
        description: row.get(5)?,
        ticket_type: row.get(6)?,
        state: row.get(7)?,
        pending_reason: row.get(8)?,
        owner_agent: row.get(9)?,
        mcp_session_id: row.get(10)?,
        created_by_session_id: row.get(11)?,
        request_urgency: row.get(12)?,
        request_reason: row.get(13)?,
        request_evidence: row.get(14)?,
        blocked_ticket_id: row.get(15)?,
        emergency_at: row.get(16)?,
        escalation_paused_remaining_ms: row.get(17)?,
        files_json: row.get(18)?,
        knowledge_refs_json: row.get(19)?,
        claim_expires_at: row.get(20)?,
        claim_hold_at: row.get(21)?,
        claim_extended_count: row.get(22)?,
        claim_paused_at: row.get(23)?,
        priority_session_id: row.get(24)?,
        expires_at: row.get(25)?,
        plan_version: row.get(26)?,
        contract_mutations: row.get(27)?,
        plan_frozen: row.get::<_, i64>(28)? != 0,
        plan_frozen_reason: row.get(29)?,
        effort_estimate: row.get(30)?,
        min_context: row.get::<_, i64>(31)?.max(0) as u64,
        min_reasoning: row.get(32)?,
        provider_policy: row.get(33)?,
        expertise_refs_json: row.get(34)?,
        env_requirements_json: row.get(35)?,
        completion_proof: row.get(36)?,
        min_track_record: row.get::<_, f64>(37)?.clamp(0.0, 1.0),
        selected_model_key: row.get(38)?,
        require_probe: row.get::<_, i64>(39)? != 0,
        probe_id: row.get(40)?,
        active_dispute_id: row.get(41)?,
        claimed_at: row.get(42)?,
        completed_at: row.get(43)?,
        actual_duration_ms: row.get(44)?,
        created_at: row.get(45)?,
        updated_at: row.get(46)?,
    })
}

pub fn list_tickets(
    conn: &Connection,
    ws: &str,
    state: Option<&str>,
) -> Result<Vec<Ticket>, TicketError> {
    let sql = format!(
        "SELECT {TICKET_SELECT_COLS}
         FROM tickets WHERE workspace_id = ?1 AND (?2 IS NULL OR state = ?2)
         ORDER BY created_at DESC LIMIT 500"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, state], row_to_ticket)
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Filter tickets for a single plan directly in SQL using `idx_tickets_workspace_plan`.
pub(crate) fn list_tickets_by_plan(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
) -> Result<Vec<Ticket>, TicketError> {
    let sql = format!(
        "SELECT {TICKET_SELECT_COLS}
         FROM tickets WHERE workspace_id = ?1 AND plan_id = ?2
         ORDER BY created_at DESC"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, plan_id], row_to_ticket)
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Explicit ticket deletion with a permanent record in `audit_log` (D27),
/// restoring any `blocked_ticket_id` paused for this bugfix/refactor ticket (D40 / `AUD-D40-02`).
pub fn delete_ticket_with_audit(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    reason: &str,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let snapshot = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        let meta = serde_json::json!({
            "title": snapshot.title,
            "last_state": snapshot.state,
            "knowledge_refs": serde_json::from_str::<serde_json::Value>(&snapshot.knowledge_refs_json)
                .unwrap_or_else(|_| serde_json::json!([])),
            "reason": reason,
        })
        .to_string();
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.delete",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &meta,
            now,
        )?;
        release_ticket_locks(conn, ws, ticket_id)?;
        conn.execute(
            "DELETE FROM tickets WHERE workspace_id = ?1 AND id = ?2",
            params![ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        if let Some(ref blocked_id) = snapshot.blocked_ticket_id {
            restore_paused_blocked_ticket(conn, ws, ticket_id, blocked_id, now)?;
        }
        Ok(snapshot)
    })();
    commit_or_rollback(conn, result)
}

fn restore_paused_blocked_ticket(
    conn: &Connection,
    ws: &str,
    blocker_ticket_id: &str,
    blocked_id: &str,
    now: i64,
) -> Result<(), TicketError> {
    let Some(bt) = get_ticket(conn, ws, blocked_id)? else {
        return Ok(());
    };
    if bt.state != "blocked" || !is_paused_for_blocker(&bt.pending_reason, blocker_ticket_id) {
        return Ok(());
    }
    let mut next_state = "open";
    let mut restored_owner = bt.owner_agent.clone();
    let mut restored_session = bt.mcp_session_id.clone();
    let mut restored_lease = bt.claim_expires_at;
    // AUD-D40-07: when the paused owner loses a target lock to another session, steer the
    // fallback `open` ticket back to that session so nobody else can claim its work.
    let mut fallback_priority_session = None;
    if bt.mcp_session_id.is_some() || bt.owner_agent.is_some() {
        match acquire_manifest_locks(conn, ws, blocked_id, &bt.files_json) {
            Ok(()) => {
                next_state = "claimed";
                let refreshed = now.saturating_add(MAX_VIRTUAL_SESSION_TTL_MS);
                restored_lease = Some(bt.claim_expires_at.map_or(refreshed, |e| e.max(refreshed)));
            }
            Err(TicketError::Duplicate(_)) => {
                // Another active ticket grabbed a target lock while paused; clear any partial
                // locks from this manifest and fall back to open.
                release_ticket_locks(conn, ws, blocked_id)?;
                restored_owner = None;
                restored_lease = None;
                fallback_priority_session = restored_session.take();
            }
            Err(e) => return Err(e),
        }
    }
    conn.execute(
        "UPDATE tickets
         SET state = ?1, pending_reason = '', owner_agent = ?2, mcp_session_id = ?3,
             claim_expires_at = ?4, priority_session_id = ?5, updated_at = ?6
         WHERE workspace_id = ?7 AND id = ?8",
        params![
            next_state,
            restored_owner,
            restored_session,
            restored_lease,
            fallback_priority_session,
            now,
            ws,
            blocked_id
        ],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "system",
        None,
        "ticket.resumed_after_bugfix",
        Some(ws),
        Some("ticket"),
        Some(blocked_id),
        &serde_json::json!({
            "resolved_bugfix_ticket": blocker_ticket_id,
            "restored_state": next_state,
            "priority_session_id": fallback_priority_session,
        })
        .to_string(),
        now,
    )?;
    Ok(())
}

/// State transition with transition-table validation + audit (T-1.5).
#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn transition(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    to: TicketState,
    actor: Actor,
    actor_id: Option<&str>,
    reason: &str,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = transition_inner(conn, ws, ticket_id, to, actor, actor_id, reason, now);
    commit_or_rollback(conn, result)
}

/// Transition core without transaction management — reused by propagation
/// so it can be wrapped in one transaction with `upsert_contract` (F2c).
#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
fn transition_inner(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    to: TicketState,
    actor: Actor,
    actor_id: Option<&str>,
    reason: &str,
    now: i64,
) -> Result<Ticket, TicketError> {
    let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
    if let Some(ref did) = t.active_dispute_id
        && actor != Actor::System
        && to != TicketState::Cancelled
    {
        return Err(TicketError::Frozen(format!(
            "ticket '{ticket_id}' is frozen by active dispute '{did}'"
        )));
    }
    if is_pending_parity_review(&t.state, &t.pending_reason)
        && actor != Actor::User
        && to != TicketState::Cancelled
    {
        return Err(TicketError::Frozen(format!(
            "ticket '{ticket_id}' is frozen awaiting human commit parity review in the Dashboard"
        )));
    }
    let from = TicketState::parse(&t.state).ok_or(TicketError::NotFound)?;
    if !can_transition(from, to, actor) {
        return Err(TicketError::InvalidTransition {
            from: from.as_str().to_string(),
            to: to.as_str().to_string(),
        });
    }
    let (owner, session) = match to {
        TicketState::Open => (None, None),
        _ => (t.owner_agent.clone(), t.mcp_session_id.clone()),
    };
    let pending_reason = if to == TicketState::Pending {
        reason.to_string()
    } else {
        String::new()
    };
    let reset_claim_meta = matches!(
        to,
        TicketState::Open | TicketState::Pending | TicketState::Done | TicketState::Cancelled
    );
    let next_claim_expires = if reset_claim_meta {
        None
    } else {
        t.claim_expires_at
    };
    let next_claim_hold = if reset_claim_meta {
        None
    } else {
        t.claim_hold_at
    };
    let next_claim_extended = if reset_claim_meta {
        0
    } else {
        t.claim_extended_count
    };
    let next_claim_paused = if reset_claim_meta {
        None
    } else {
        t.claim_paused_at
    };
    let next_emergency_at = if matches!(to, TicketState::Done | TicketState::Cancelled) {
        None
    } else {
        t.emergency_at
    };
    let next_escalation_paused = if matches!(to, TicketState::Done | TicketState::Cancelled) {
        None
    } else {
        t.escalation_paused_remaining_ms
    };
    // Preserve `selected_model_key` on Review/Done so post-commit provenance reverts stay attributed (F38).
    let next_selected_model_key = if matches!(
        to,
        TicketState::Open | TicketState::Pending | TicketState::Cancelled
    ) {
        None
    } else {
        t.selected_model_key.clone()
    };
    // Record completion duration for effort auto-calibration (F40).
    let (next_claimed_at, next_completed_at, next_actual_duration_ms) =
        if to == TicketState::Done && from != TicketState::Done {
            (
                t.claimed_at,
                Some(now),
                t.claimed_at
                    .map(|started| now.saturating_sub(started).max(0)),
            )
        } else if matches!(
            to,
            TicketState::Open | TicketState::Pending | TicketState::Cancelled
        ) {
            (None, None, None)
        } else {
            (t.claimed_at, t.completed_at, t.actual_duration_ms)
        };
    conn.execute(
        "UPDATE tickets
            SET state = ?1,
                pending_reason = ?2,
                owner_agent = ?3,
                mcp_session_id = ?4,
                claim_expires_at = ?5,
                claim_hold_at = ?6,
                claim_extended_count = ?7,
                claim_paused_at = ?8,
                emergency_at = ?9,
                escalation_paused_remaining_ms = ?10,
                selected_model_key = ?11,
                claimed_at = ?12,
                completed_at = ?13,
                actual_duration_ms = ?14,
                updated_at = ?15
          WHERE workspace_id = ?16 AND id = ?17",
        params![
            to.as_str(),
            pending_reason,
            owner,
            session,
            next_claim_expires,
            next_claim_hold,
            next_claim_extended,
            next_claim_paused,
            next_emergency_at,
            next_escalation_paused,
            next_selected_model_key,
            next_claimed_at,
            next_completed_at,
            next_actual_duration_ms,
            now,
            ws,
            ticket_id
        ],
    )
    .map_err(|e| from_db(db_err(e)))?;
    if matches!(
        to,
        TicketState::Open | TicketState::Pending | TicketState::Done | TicketState::Cancelled
    ) {
        release_ticket_locks(conn, ws, ticket_id)?;
    }
    audit(
        conn,
        match actor {
            Actor::System => "system",
            Actor::User => "user",
            Actor::Agent => "oauth",
        },
        actor_id,
        "ticket.transition",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "from": from.as_str(),
            "to": to.as_str(),
            "reason": reason,
            "mcp_session_id": t.mcp_session_id,
        })
        .to_string(),
        now,
    )?;
    // F38: persist empirical reputation outcome atomically with review decisions.
    if to == TicketState::Done && from != TicketState::Done {
        crate::reputation::record_ticket_reputation_outcome(
            conn,
            ws,
            ticket_id,
            t.mcp_session_id.as_deref(),
            t.selected_model_key.as_deref(),
            ReputationOutcome::Completed,
            now,
        )
        .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
    } else if from == TicketState::Review && to == TicketState::InProgress {
        crate::reputation::record_ticket_reputation_outcome(
            conn,
            ws,
            ticket_id,
            t.mcp_session_id.as_deref(),
            t.selected_model_key.as_deref(),
            ReputationOutcome::Rejected,
            now,
        )
        .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
    }
    if matches!(to, TicketState::Done | TicketState::Cancelled) {
        // AUD-D40-06: widen the blocked ticket's manifest from the split's `op: "create"` targets
        // only now (verified applied edits, same transaction) so a cancelled split leaves it intact.
        if to == TicketState::Done && t.ticket_type.as_deref() == Some("refactor") {
            apply_deferred_blocked_scope_expansion(conn, ws, &t, now)?;
        }
        // D40: restore any paused `blocked_ticket_id` owned by the creator after bugfix completes or cancels.
        if let Some(ref blocked_id) = t.blocked_ticket_id {
            restore_paused_blocked_ticket(conn, ws, ticket_id, blocked_id, now)?;
        }
    }
    if to == TicketState::Done {
        // Count of restored children is not needed by transition_inner; errors propagate via `?`.
        let _restored = restore_unblocked_pending_children(conn, ws, ticket_id, now)?;
        // D40 / I2-C.2 / AUD-D40-08: close overlapping `requested`/`under_review`/`emergency`
        // requests of the same `ticket_type` (`bugfix` or `refactor`) as `duplicate_resolved`
        // ONLY when the completed ticket has verified applied edits (active non-no-op
        // `edit_provenance` and disk file presence when project_dir exists).
        if let Some(done_type) = t
            .ticket_type
            .as_deref()
            .filter(|tt| matches!(*tt, "bugfix" | "refactor"))
        {
            let done_targets = parse_ticket_files(&t.files_json);
            if !done_targets.is_empty() {
                let mut dup_stmt = conn
                    .prepare(
                        "SELECT id, files_json FROM tickets
                         WHERE workspace_id = ?1
                           AND id <> ?2
                           AND ticket_type = ?3
                           AND state IN ('requested','under_review','emergency')",
                    )
                    .map_err(|e| from_db(db_err(e)))?;
                let candidates: Vec<(String, String)> = dup_stmt
                    .query_map(params![ws, ticket_id, done_type], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .map_err(|e| from_db(db_err(e)))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| from_db(db_err(e)))?;
                for (dup_id, dup_files) in candidates {
                    let dup_targets = parse_ticket_files(&dup_files);
                    if targets_overlap(&done_targets, &dup_targets)
                        && verify_ticket_applied_for_targets(conn, ws, ticket_id, &dup_targets)?
                    {
                        conn.execute(
                            "UPDATE tickets
                             SET state = 'cancelled', pending_reason = 'duplicate_resolved',
                                 emergency_at = NULL, escalation_paused_remaining_ms = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, ws, &dup_id],
                        )
                        .map_err(|e| from_db(db_err(e)))?;
                        conn.execute(
                            "UPDATE ticket_notices SET state = 'acked'
                             WHERE workspace_id = ?1 AND ticket_id = ?2
                               AND kind IN ('ticket_requested','ticket_emergency') AND state = 'pending'",
                            params![ws, &dup_id],
                        )
                        .map_err(|e| from_db(db_err(e)))?;
                        insert_notice(
                            conn,
                            ws,
                            &dup_id,
                            "system",
                            "",
                            NoticeKind::TicketRequestRejected.as_str(),
                            &format!(
                                "duplicate_resolved: covered by completed {done_type} ticket {ticket_id}"
                            ),
                            now,
                        )?;
                        audit(
                            conn,
                            "system",
                            None,
                            "ticket.duplicate_resolved",
                            Some(ws),
                            Some("ticket"),
                            Some(&dup_id),
                            &serde_json::json!({
                                "resolved_by_ticket_id": ticket_id,
                                "ticket_type": done_type,
                                "reason": "duplicate_resolved",
                            })
                            .to_string(),
                            now,
                        )?;
                    }
                }
            }
        }
        if let Some(ref pid) = t.plan_id {
            crate::plans::maybe_complete_plan(conn, ws, pid, now)?;
        }
    }
    get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
}

pub(crate) fn commit_or_rollback<T>(
    conn: &Connection,
    result: Result<T, TicketError>,
) -> Result<T, TicketError> {
    match result {
        Ok(v) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| from_db(db_err(e)))?;
            Ok(v)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Atomic claim (T-1.5): only one agent/session wins; dependencies must be done.
pub fn try_claim(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
    lease_ms: i64,
) -> Result<Option<Ticket>, TicketError> {
    try_claim_with_session(conn, ws, ticket_id, agent_id, None, now, lease_ms)
}

/// Atomic claim binding both `owner_agent` and `mcp_session_id` (D29 / T-9.9 / D40).
/// Uses `lease_ms` directly as the claim lease while enforcing F37 capability matching.
#[allow(clippy::too_many_arguments)] // maps 1:1 to claim parameters + session binding
pub fn try_claim_with_session(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    mcp_session_id: Option<&str>,
    now: i64,
    lease_ms: i64,
) -> Result<Option<Ticket>, TicketError> {
    try_claim_with_capability(
        conn,
        ws,
        ticket_id,
        agent_id,
        mcp_session_id,
        None,
        now,
        Some(lease_ms),
    )
    .map(|opt| opt.map(|o| o.ticket))
}

/// Atomic claim with F37 capability matching, optional `model_override`, and effort-to-window policy.
///
/// When `explicit_lease_ms` is `None`, the claim lease duration is derived from
/// `workspace_capability_policy` and `ticket.effort_estimate` (`xs`=3m, `s`=30m, `m`/`l`=30m).
/// On capability rejection, the transaction rolls back first and a `ticket.claim_rejected` audit
/// entry is persisted outside the rolled-back transaction before returning `CapabilityRejected`.
#[allow(clippy::too_many_arguments)] // maps 1:1 to claim parameters + capability policy inputs
pub fn try_claim_with_capability(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    mcp_session_id: Option<&str>,
    model_override: Option<&str>,
    now: i64,
    explicit_lease_ms: Option<i64>,
) -> Result<Option<ClaimOutcome>, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let mut rejected_audit_meta: Option<String> = None;
    let result = (|| -> Result<Option<ClaimOutcome>, TicketError> {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state == "requested" || t.state == "under_review" {
            return Err(TicketError::RequestReviewPending {
                emergency_at: t.emergency_at,
            });
        }
        if let Some(ref did) = t.active_dispute_id {
            return Err(TicketError::Frozen(format!(
                "ticket '{ticket_id}' is frozen by active dispute '{did}'"
            )));
        }
        if !matches!(t.state.as_str(), "open" | "emergency" | "unfinished") {
            return Ok(None); // double claim: loses, not a false success
        }
        // D40: tickets bound to `created_by_session_id` (approved creator-only or emergency)
        // may only be claimed by that creator session until Lead releases ownership.
        if let Some(ref creator_sid) = t.created_by_session_id
            && mcp_session_id != Some(creator_sid.as_str())
        {
            return Err(TicketError::CreatorOwnershipLocked(format!(
                "ticket '{ticket_id}' is reserved for creator session '{creator_sid}' unless released by Lead Planner"
            )));
        }
        // I2-C.3: `priority_session_id` steering prevents other workers from racing/prepping a steered ticket.
        if let Some(ref prio_sid) = t.priority_session_id
            && mcp_session_id != Some(prio_sid.as_str())
        {
            return Err(TicketError::CreatorOwnershipLocked(format!(
                "ticket '{ticket_id}' is prioritized for session '{prio_sid}'"
            )));
        }

        // F37 capability matching against workspace policy, session manifest, profile, and read log.
        let mut policy = crate::capability::get_workspace_policy(conn, ws)
            .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
        let base_m_window_ms = policy.m_claim_window_ms;
        // Planner-steered `effort = l` tickets bypass EffortPlannerAssignedOnly for the target session.
        let planner_assigned_l = t.effort_estimate == "l"
            && mcp_session_id.is_some()
            && t.priority_session_id.as_deref() == mcp_session_id;
        if planner_assigned_l {
            policy.allow_self_claim_effort_l = true;
        }
        let session_snapshot = crate::capability::load_session_snapshot(conn, ws, mcp_session_id)
            .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
        let knowledge_reads = match mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sid) => crate::capability::list_knowledge_read_paths(conn, ws, sid)
                .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?,
            None => std::collections::BTreeSet::new(),
        };
        let reputations =
            crate::reputation::list_session_reputations(conn, ws, &session_snapshot.models)
                .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
        let req = t.requirements();
        let probe_status = crate::probes::evaluate_probe_gate(
            conn,
            ws,
            mcp_session_id,
            &req,
            &session_snapshot.models,
            &reputations,
            &policy.reputation_policy(),
            model_override,
            now,
        )
        .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
        let match_res = match_session_to_ticket_with_probe(
            &session_snapshot,
            &req,
            &policy,
            &knowledge_reads,
            model_override,
            &reputations,
            probe_status.as_ref(),
            now,
        );
        if !match_res.allowed {
            let message = format!(
                "ticket '{ticket_id}' claim rejected: session does not satisfy {} requirement(s)",
                match_res.rejections.len()
            );
            rejected_audit_meta = Some(
                serde_json::json!({
                    "mcp_session_id": mcp_session_id,
                    "effort_estimate": t.effort_estimate,
                    "model_override": model_override,
                    "window_behavior": match_res.window_behavior,
                    "rejections": match_res.rejections,
                })
                .to_string(),
            );
            return Err(TicketError::CapabilityRejected {
                message,
                rejections: match_res.rejections,
                window_behavior: match_res.window_behavior,
            });
        }

        // dependency not finished → claim is blocked
        let mut stmt = conn
            .prepare(
                "SELECT d.depends_on_id, t2.state
                 FROM ticket_dependencies d
                 JOIN tickets t2 ON t2.workspace_id = d.workspace_id AND t2.id = d.depends_on_id
                 WHERE d.workspace_id = ?1 AND d.ticket_id = ?2",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let deps: Vec<(String, String)> = stmt
            .query_map(params![ws, ticket_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;
        for (dep_id, dep_state) in &deps {
            if dep_state != "done" {
                return Err(TicketError::ClaimBlocked {
                    dependency: dep_id.clone(),
                });
            }
        }

        // AUD-D40-07: a refactor split must lock its source files at file level (defense-in-depth
        // behind `create_ticket_request` / `approve_ticket_request` validation), before any
        // blocked ticket is paused for it.
        if t.ticket_type.as_deref() == Some("refactor") && t.blocked_ticket_id.is_some() {
            validate_split_source_file_locks(&parse_ticket_files_strict(&t.files_json)?)
                .map_err(|e| TicketError::InvalidRequest(e.to_string()))?;
        }

        // D40 anti-self-locking: if this bugfix/refactor ticket specifies `blocked_ticket_id`
        // currently held by the same session, pause that ticket and release its locks before
        // acquiring locks.
        if let Some(ref blocked_id) = t.blocked_ticket_id
            && let Some(bt) = get_ticket(conn, ws, blocked_id)?
            && matches!(bt.state.as_str(), "claimed" | "in_progress")
            && mcp_session_id.is_some()
            && bt.mcp_session_id.as_deref() == mcp_session_id
        {
            let pause_reason = paused_for_blocker_reason(t.ticket_type.as_deref(), ticket_id);
            release_ticket_locks(conn, ws, blocked_id)?;
            conn.execute(
                "UPDATE tickets SET state = 'blocked', pending_reason = ?1, updated_at = ?2
                 WHERE workspace_id = ?3 AND id = ?4",
                params![&pause_reason, now, ws, blocked_id],
            )
            .map_err(|e| from_db(db_err(e)))?;
            audit(
                conn,
                "system",
                Some(agent_id),
                "ticket.paused_for_bugfix",
                Some(ws),
                Some("ticket"),
                Some(blocked_id),
                &serde_json::json!({
                    "bugfix_ticket_id": ticket_id,
                    "blocker_ticket_type": t.ticket_type,
                    "pending_reason": pause_reason,
                    "mcp_session_id": mcp_session_id,
                })
                .to_string(),
                now,
            )?;
        }

        // Eager granular locking (D31 / T-11.3): acquire all (path, symbol) locks from
        // `files_json` atomically before marking the ticket claimed. Any conflict rolls back
        // the entire claim transaction (fail-fast).
        acquire_manifest_locks(conn, ws, ticket_id, &t.files_json)?;

        let effective_lease_ms = explicit_lease_ms.unwrap_or(match match_res.window_behavior {
            ClaimWindowBehavior::Fixed { window_ms }
            | ClaimWindowBehavior::AutoExtend { window_ms }
            | ClaimWindowBehavior::HoldAndPause { window_ms, .. } => window_ms,
            ClaimWindowBehavior::PlannerAssignedOnly => base_m_window_ms,
        });
        let lease_expiry = now.saturating_add(effective_lease_ms.max(0));
        conn.execute(
            "UPDATE tickets SET state = 'claimed', owner_agent = ?1, mcp_session_id = ?2,
                 selected_model_key = ?3,
                 claim_expires_at = ?4, claim_hold_at = NULL, claim_extended_count = 0,
                 claim_paused_at = NULL, claimed_at = ?5, completed_at = NULL,
                 actual_duration_ms = NULL, priority_session_id = NULL, updated_at = ?5
             WHERE workspace_id = ?6 AND id = ?7 AND state IN ('open','emergency','unfinished')",
            params![
                agent_id,
                mcp_session_id,
                match_res.selected_model_key,
                lease_expiry,
                now,
                ws,
                ticket_id
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            "oauth",
            Some(agent_id),
            "ticket.claim",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "mcp_session_id": mcp_session_id,
                "effort_estimate": t.effort_estimate,
                "selected_model_key": match_res.selected_model_key,
                "model_override": model_override,
                "derived_tier": match_res.derived_tier.as_str(),
                "window_ms": effective_lease_ms,
            })
            .to_string(),
            now,
        )?;
        Ok(get_ticket(conn, ws, ticket_id)?.map(|ticket| ClaimOutcome {
            ticket,
            selected_model_key: match_res.selected_model_key,
            window_behavior: match_res.window_behavior,
            derived_tier: match_res.derived_tier,
        }))
    })();
    let committed = commit_or_rollback(conn, result);
    if let (Err(TicketError::CapabilityRejected { .. }), Some(meta)) =
        (&committed, rejected_audit_meta)
    {
        // Persist audit evidence outside the rolled-back claim transaction so rejections stay observable.
        audit(
            conn,
            "oauth",
            Some(agent_id),
            "ticket.claim_rejected",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &meta,
            now,
        )?;
    }
    committed
}

/// Automatically extend an expired `effort = 's'` claim by the workspace's `s_claim_window_ms`
/// without entering `claim_hold_at`, bounded by `MAX_CLAIM_EXTEND_COUNT` (F37 / T-37.2).
///
/// Returns `Ok(Some(new_claim_expires_at))` when extended, or `Ok(None)` when ineligible.
pub fn auto_extend_s_claim(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    now: i64,
) -> Result<Option<i64>, TicketError> {
    let meta = conn
        .query_row(
            "SELECT COALESCE(p.s_claim_window_ms, ?1), t.claim_extended_count
             FROM tickets t
             LEFT JOIN workspace_capability_policy p ON p.workspace_id = t.workspace_id
             WHERE t.workspace_id = ?2 AND t.id = ?3
               AND t.state IN ('claimed','in_progress')
               AND t.effort_estimate = 's'
               AND t.claim_expires_at IS NOT NULL AND t.claim_expires_at <= ?4
               AND t.claim_hold_at IS NULL
               AND t.claim_paused_at IS NULL
               AND t.active_dispute_id IS NULL
               AND t.claim_extended_count < ?5",
            params![
                DEFAULT_S_CLAIM_WINDOW_MS,
                ws,
                ticket_id,
                now,
                MAX_CLAIM_EXTEND_COUNT
            ],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;
    let Some((window_ms, prev_count)) = meta else {
        return Ok(None);
    };
    let next_exp = now.saturating_add(window_ms.max(0));
    let n = conn
        .execute(
            "UPDATE tickets
             SET claim_expires_at = ?1,
                 claim_extended_count = claim_extended_count + 1,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4
               AND state IN ('claimed','in_progress')
               AND effort_estimate = 's'
               AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?2
               AND claim_hold_at IS NULL
               AND claim_paused_at IS NULL
               AND active_dispute_id IS NULL
               AND claim_extended_count < ?5",
            params![next_exp, now, ws, ticket_id, MAX_CLAIM_EXTEND_COUNT],
        )
        .map_err(|e| from_db(db_err(e)))?;
    if n == 0 {
        return Ok(None);
    }
    audit(
        conn,
        "system",
        None,
        "ticket.claim_auto_extended",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "reason": "effort_s_auto_extend",
            "effort_estimate": "s",
            "window_ms": window_ms.max(0),
            "claim_expires_at": next_exp,
            "claim_extended_count": prev_count.saturating_add(1),
        })
        .to_string(),
        now,
    )?;
    Ok(Some(next_exp))
}

/// Extend a claim lease; false when the ticket is not owned by the agent or is no longer claimed.
pub fn renew_lease(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
    lease_ms: i64,
) -> Result<bool, TicketError> {
    let lease_expiry = now.saturating_add(lease_ms.max(0));
    let n = conn
        .execute(
            "UPDATE tickets SET claim_expires_at = ?1, updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4 AND owner_agent = ?5
               AND state IN ('claimed','in_progress')
               AND claim_hold_at IS NULL",
            params![lease_expiry, now, ws, ticket_id, agent_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n > 0)
}

/// Pause claim deadline while an in-flight `buffer.commit` or `job.wait` executes (I2-C.3).
pub fn pause_claim_timer(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    now: i64,
) -> Result<bool, TicketError> {
    let n = conn
        .execute(
            "UPDATE tickets
             SET claim_paused_at = ?1, updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3
               AND state IN ('claimed','in_progress','unfinished')
               AND claim_expires_at IS NOT NULL
               AND claim_hold_at IS NULL
               AND claim_paused_at IS NULL",
            params![now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n > 0)
}

/// Resume claim deadline after an in-flight `buffer.commit` or `job.wait`, shifting
/// `claim_expires_at` forward by the elapsed pause duration (I2-C.3).
pub fn resume_claim_timer(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    now: i64,
) -> Result<bool, TicketError> {
    let Some(t) = get_ticket(conn, ws, ticket_id)? else {
        return Ok(false);
    };
    let Some(paused_at) = t.claim_paused_at else {
        return Ok(false);
    };
    let delta = now.saturating_sub(paused_at).max(0);
    let next_exp = t.claim_expires_at.map(|exp| exp.saturating_add(delta));
    let n = conn
        .execute(
            "UPDATE tickets
             SET claim_expires_at = ?1, claim_paused_at = NULL, updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4 AND claim_paused_at IS NOT NULL",
            params![next_exp, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n > 0)
}

/// Extend a held or active claim window (I2-C.3):
/// - Workers may extend **at most once** (`MAX_CLAIM_EXTEND_COUNT = 1`) for up to **10 minutes** (`MAX_CLAIM_EXTEND_MS = 600_000`).
/// - Lead Planner / Operator (`is_lead_override = true`) may extend any specific claimed/in_progress/held ticket.
// maps 1:1 to claim extension ownership, bounds, and timestamp
#[allow(clippy::too_many_arguments)]
pub fn extend_ticket_claim(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
    is_lead_override: bool,
    extend_ms: i64,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        let policy = crate::capability::get_workspace_policy(conn, ws)
            .map_err(|e| TicketError::Db(DbError::Sql(e.to_string())))?;
        let is_multi_session = matches!(t.effort_estimate.as_str(), "m" | "l");
        let max_extend_count = if is_multi_session {
            policy.m_max_claim_extends.max(0)
        } else {
            MAX_CLAIM_EXTEND_COUNT
        };
        let max_extend_ms = if is_multi_session {
            MAX_CLAIM_EXTEND_MS.max(policy.m_claim_window_ms)
        } else {
            MAX_CLAIM_EXTEND_MS
        };
        if extend_ms <= 0 || extend_ms > max_extend_ms {
            return Err(TicketError::Duplicate(format!(
                "extend_ms must be in 1..={max_extend_ms} ms"
            )));
        }
        if let Some(ref did) = t.active_dispute_id {
            return Err(TicketError::Frozen(format!(
                "ticket '{ticket_id}' is frozen by active dispute '{did}'"
            )));
        }
        if !matches!(t.state.as_str(), "claimed" | "in_progress" | "unfinished") {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "claimed".into(),
            });
        }
        let owned = match session_id {
            Some(sid) if !sid.trim().is_empty() => t.mcp_session_id.as_deref() == Some(sid),
            _ => t.owner_agent.as_deref() == Some(agent_id),
        };
        if !owned && !is_lead_override {
            return Err(TicketError::CreatorOwnershipLocked(format!(
                "ticket '{ticket_id}' is not owned by this session/agent"
            )));
        }
        if !is_lead_override && t.claim_extended_count >= max_extend_count {
            return Err(TicketError::ClaimExtendExhausted);
        }
        let base = if t.claim_hold_at.is_some() {
            now
        } else {
            t.claim_expires_at.unwrap_or(now).max(now)
        };
        let next_exp = base.saturating_add(extend_ms);
        let next_count = if is_lead_override && !owned {
            t.claim_extended_count
        } else {
            t.claim_extended_count.saturating_add(1)
        };
        conn.execute(
            "UPDATE tickets
             SET claim_expires_at = ?1,
                 claim_hold_at = NULL,
                 claim_extended_count = ?2,
                 claim_paused_at = NULL,
                 updated_at = ?3
             WHERE workspace_id = ?4 AND id = ?5",
            params![next_exp, next_count, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            if is_lead_override && !owned {
                "lead"
            } else {
                "oauth"
            },
            Some(agent_id),
            "ticket.claim_extended",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "was_on_hold": t.claim_hold_at.is_some(),
                "extend_ms": extend_ms,
                "claim_expires_at": next_exp,
                "claim_extended_count": next_count,
                "lead_override": is_lead_override && !owned,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Set or clear `priority_session_id` steering on an open/unclaimed ticket (I2-C.3).
pub fn set_ticket_priority_session(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    priority_session_id: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if !matches!(
            t.state.as_str(),
            "open" | "requested" | "under_review" | "emergency" | "blocked" | "pending"
        ) {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "open".into(),
            });
        }
        let clean = priority_session_id.map(str::trim).filter(|s| !s.is_empty());
        conn.execute(
            "UPDATE tickets SET priority_session_id = ?1, updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![clean, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.set_priority",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({ "priority_session_id": clean }).to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Verify that `ticket_id` has at least one active (non-reverted, non-no-op) `edit_provenance`
/// record covering `targets`, and when `workspaces.project_dir` exists on disk, verify the
/// file presence on disk before allowing `duplicate_resolved` cancellation (I2-C.2).
pub fn verify_ticket_applied_for_targets(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    targets: &[FileTarget],
) -> Result<bool, TicketError> {
    let provs = crate::edit_provenance::list_provenance(conn, ws, None, Some(ticket_id), 200)?;
    let proj_dir_opt: Option<String> = conn
        .query_row(
            "SELECT project_dir FROM workspaces WHERE id = ?1",
            params![ws],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;
    let proj_root = proj_dir_opt
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir());

    for target in targets {
        for entry in &provs {
            if entry.reverted_at.is_some() || entry.path != target.path {
                continue;
            }
            let meaningful = entry.op == "deleted" || entry.before_hash != entry.after_hash;
            if !meaningful {
                continue;
            }
            if let Some(ref root) = proj_root {
                let abs = root.join(&entry.path);
                if entry.op == "deleted" {
                    if !abs.exists() {
                        return Ok(true);
                    }
                } else if abs.exists() {
                    return Ok(true);
                }
            } else {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Release all `ticket_locks` owned by the ticket (on commit, discard, release, or `pending`).
pub fn release_ticket_locks(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<u32, TicketError> {
    let n = conn
        .execute(
            "DELETE FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2",
            params![ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

/// Move expired virtual sessions to `pending` (`pending_reason = 'expired'`),
/// release `ticket_locks`, and propagate `pending` (`pending_reason = 'reference pending'`)
/// to all downstream tickets in both `ticket_refs` and `ticket_dependencies` (D28).
pub fn expire_virtual_session_to_pending(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    now: i64,
) -> Result<Vec<String>, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = expire_virtual_session_to_pending_inner(conn, ws, ticket_id, now);
    commit_or_rollback(conn, result)
}

fn expire_virtual_session_to_pending_inner(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    now: i64,
) -> Result<Vec<String>, TicketError> {
    let root = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
    let root_state = TicketState::parse(&root.state).ok_or(TicketError::NotFound)?;
    if matches!(
        root_state,
        TicketState::Open | TicketState::Claimed | TicketState::InProgress | TicketState::Blocked
    ) {
        conn.execute(
            "UPDATE tickets SET state = 'pending', pending_reason = 'expired',
                 claim_expires_at = NULL, claim_hold_at = NULL, claim_extended_count = 0,
                 claim_paused_at = NULL, updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        release_ticket_locks(conn, ws, ticket_id)?;
        audit(
            conn,
            "system",
            None,
            "ticket.pending",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            r#"{"reason":"expired"}"#,
            now,
        )?;
    }

    let mut cascaded = Vec::new();
    let mut visited = std::collections::HashSet::from([ticket_id.to_string()]);
    let mut queue = std::collections::VecDeque::from([ticket_id.to_string()]);

    while let Some(parent_id) = queue.pop_front() {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT child_id FROM (
                    SELECT ticket_id AS child_id FROM ticket_refs
                     WHERE workspace_id = ?1 AND ref_ticket_id = ?2
                    UNION
                    SELECT ticket_id AS child_id FROM ticket_dependencies
                     WHERE workspace_id = ?1 AND depends_on_id = ?2
                 )",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let children: Vec<String> = stmt
            .query_map(params![ws, parent_id], |r| r.get(0))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;

        for child_id in children {
            if !visited.insert(child_id.clone()) {
                continue;
            }
            let Some(child) = get_ticket(conn, ws, &child_id)? else {
                continue;
            };
            let Some(st) = TicketState::parse(&child.state) else {
                continue;
            };
            if matches!(
                st,
                TicketState::Open
                    | TicketState::Claimed
                    | TicketState::InProgress
                    | TicketState::Blocked
            ) {
                conn.execute(
                    "UPDATE tickets SET state = 'pending', pending_reason = 'reference pending',
                         updated_at = ?1
                     WHERE workspace_id = ?2 AND id = ?3",
                    params![now, ws, child_id],
                )
                .map_err(|e| from_db(db_err(e)))?;
                release_ticket_locks(conn, ws, &child_id)?;
                insert_notice(
                    conn,
                    ws,
                    &child_id,
                    &parent_id,
                    "",
                    NoticeKind::PlanChanged.as_str(),
                    &format!(
                        "reference pending: parent ticket {parent_id} entered pending status (expired)"
                    ),
                    now,
                )?;
                audit(
                    conn,
                    "system",
                    None,
                    "ticket.pending",
                    Some(ws),
                    Some("ticket"),
                    Some(&child_id),
                    &serde_json::json!({
                        "reason": "reference pending",
                        "parent_ticket": parent_id,
                    })
                    .to_string(),
                    now,
                )?;
                cascaded.push(child_id.clone());
                queue.push_back(child_id);
            }
        }
    }

    Ok(cascaded)
}

/// Resume a `pending` ticket with a new validity `ttl_ms <= MAX_VIRTUAL_SESSION_TTL_MS` (1_800_000 ms),
/// and automatically restore downstream `reference pending` tickets that are no longer blocked (D28).
pub fn resume_pending_ticket(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    ttl_ms: i64,
    now: i64,
) -> Result<(Ticket, Vec<String>), TicketError> {
    resume_pending_ticket_with_session(conn, ws, ticket_id, agent_id, None, ttl_ms, now)
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to resume parameters + session binding
pub fn resume_pending_ticket_with_session(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    mcp_session_id: Option<&str>,
    ttl_ms: i64,
    now: i64,
) -> Result<(Ticket, Vec<String>), TicketError> {
    if ttl_ms <= 0 || ttl_ms > MAX_VIRTUAL_SESSION_TTL_MS {
        return Err(TicketError::Duplicate(format!(
            "expires_in_ms must be in 1..={MAX_VIRTUAL_SESSION_TTL_MS} ms (max 30 minutes)"
        )));
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        let from = TicketState::parse(&t.state).ok_or(TicketError::NotFound)?;
        if from != TicketState::Pending {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "claimed".into(),
            });
        }
        if is_pending_parity_review(&t.state, &t.pending_reason) {
            return Err(TicketError::Frozen(format!(
                "ticket '{ticket_id}' is frozen awaiting human commit parity review in the Dashboard"
            )));
        }
        acquire_manifest_locks(conn, ws, ticket_id, &t.files_json)?;
        conn.execute(
            "UPDATE tickets SET state = 'claimed', pending_reason = '', owner_agent = ?1,
                 mcp_session_id = COALESCE(?2, mcp_session_id),
                 claim_expires_at = ?3, claim_hold_at = NULL, claim_extended_count = 0,
                 claim_paused_at = NULL, updated_at = ?4
             WHERE workspace_id = ?5 AND id = ?6",
            params![agent_id, mcp_session_id, now + ttl_ms, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            "oauth",
            Some(agent_id),
            "ticket.resume",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({ "ttl_ms": ttl_ms }).to_string(),
            now,
        )?;
        let restored = restore_unblocked_pending_children(conn, ws, ticket_id, now)?;
        let updated = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        Ok((updated, restored))
    })();
    commit_or_rollback(conn, result)
}

fn restore_unblocked_pending_children(
    conn: &Connection,
    ws: &str,
    parent_id: &str,
    now: i64,
) -> Result<Vec<String>, TicketError> {
    let mut restored = Vec::new();
    let mut queue = std::collections::VecDeque::from([parent_id.to_string()]);
    let mut visited = std::collections::HashSet::from([parent_id.to_string()]);

    while let Some(cur_parent) = queue.pop_front() {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT child_id FROM (
                    SELECT ticket_id AS child_id FROM ticket_refs
                     WHERE workspace_id = ?1 AND ref_ticket_id = ?2
                    UNION
                    SELECT ticket_id AS child_id FROM ticket_dependencies
                     WHERE workspace_id = ?1 AND depends_on_id = ?2
                 )",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let children: Vec<String> = stmt
            .query_map(params![ws, cur_parent], |r| r.get(0))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;

        for child_id in children {
            if !visited.insert(child_id.clone()) {
                continue;
            }
            let Some(child) = get_ticket(conn, ws, &child_id)? else {
                continue;
            };
            if child.state != "pending" || child.pending_reason != "reference pending" {
                continue;
            }
            let still_blocked: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM (
                        SELECT r.ref_ticket_id AS up_id FROM ticket_refs r
                          JOIN tickets t ON t.workspace_id = r.workspace_id AND t.id = r.ref_ticket_id
                         WHERE r.workspace_id = ?1 AND r.ticket_id = ?2 AND t.state = 'pending'
                        UNION
                        SELECT d.depends_on_id AS up_id FROM ticket_dependencies d
                          JOIN tickets t ON t.workspace_id = d.workspace_id AND t.id = d.depends_on_id
                         WHERE d.workspace_id = ?1 AND d.ticket_id = ?2 AND t.state = 'pending'
                     )",
                    params![ws, child_id],
                    |r| r.get(0),
                )
                .map_err(|e| from_db(db_err(e)))?;
            if still_blocked > 0 {
                continue;
            }
            let next_state = if child.owner_agent.is_some() {
                "claimed"
            } else {
                "open"
            };
            conn.execute(
                "UPDATE tickets SET state = ?1, pending_reason = '', updated_at = ?2
                 WHERE workspace_id = ?3 AND id = ?4",
                params![next_state, now, ws, child_id],
            )
            .map_err(|e| from_db(db_err(e)))?;
            audit(
                conn,
                "system",
                None,
                "ticket.pending_restored",
                Some(ws),
                Some("ticket"),
                Some(&child_id),
                &serde_json::json!({ "restored_state": next_state }).to_string(),
                now,
            )?;
            restored.push(child_id.clone());
            queue.push_back(child_id);
        }
    }

    Ok(restored)
}

/// Freeze a ticket into `pending` (`PENDING_REASON_PARITY_REVIEW`) when Commit Parity Gate
/// escalates a public contract or capability reduction to human review (`F44` / `T-44.4`).
///
/// Keeps `owner_agent`, `mcp_session_id`, `selected_model_key`, and `ticket_locks` intact so
/// staged virtual buffers cannot collide with another worker while waiting for the operator.
/// Persists the structured review payload in both `ticket_notes` (pre-acked system record so it
/// does not spam `_operator_notes`) and `audit_log` (`commit_parity.review_requested`, zero DB
/// migration). Returns `(updated_ticket, note_id, audit_id)`.
pub fn freeze_ticket_for_parity_review(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    review_payload_json: &str,
    now: i64,
) -> Result<(Ticket, String, String), TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        let from = TicketState::parse(&t.state).ok_or(TicketError::NotFound)?;
        let already_frozen = is_pending_parity_review(&t.state, &t.pending_reason);
        if !already_frozen
            && !matches!(
                from,
                TicketState::Claimed | TicketState::InProgress | TicketState::Unfinished
            )
        {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: TicketState::Pending.as_str().to_string(),
            });
        }
        conn.execute(
            "UPDATE tickets
             SET state = 'pending',
                 pending_reason = ?1,
                 claim_expires_at = NULL,
                 claim_hold_at = NULL,
                 claim_paused_at = NULL,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![PENDING_REASON_PARITY_REVIEW, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;

        let note_id = new_id("tn");
        conn.execute(
            "INSERT INTO ticket_notes (
                 id, workspace_id, ticket_id, author, category, note,
                 acked_by_agent, acked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, 'general', ?5, 'system', ?6, ?6)",
            params![
                note_id,
                ws,
                ticket_id,
                PARITY_REVIEW_NOTE_AUTHOR,
                review_payload_json,
                now
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;

        let audit_id = audit_returning_id(
            conn,
            "system",
            Some(agent_id),
            "commit_parity.review_requested",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            review_payload_json,
            now,
        )?;
        let updated = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        Ok((updated, note_id, audit_id))
    })();
    commit_or_rollback(conn, result)
}

/// Janitor (D16, D28, D40, I2-C.3, I2-C.4, F44/T-44.4):
/// 1. Escalates due `emergency`-urgency `requested` tickets (> 3 min without Lead review) to `emergency`
///    (skipping `under_review` where escalation timer is paused).
/// 2. First expiry of a non-paused claim puts the ticket into grace hold (`claim_hold_at = now`,
///    `claim_expires_at = now + CLAIM_HOLD_GRACE_MS`) instead of rejecting immediately, so the AI
///    can extend once (max 10 minutes) and continue its held work.
/// 3. Expired held/already-extended virtual sessions (`ticket_locks`) move to `pending` (`expired`) + cascade.
/// 4. Expired held/already-extended regular claims release back to `open`.
/// 5. Expired tickets in `open`/`blocked`/`cancelled` state are deleted with audit,
///    excluding `blocked` tickets still referenced as `blocked_ticket_id` by an active ticket
///    (`state NOT IN ('done','cancelled')`) in the same workspace (`AUD-D40-01`).
pub fn janitor_run_with_events(
    conn: &Connection,
    now: i64,
) -> Result<(u32, u32, Vec<EscalatedEmergency>), TicketError> {
    let escalated = escalate_due_emergency_requests(conn, now)?;

    // Stage 0.5 (F37 / T-37.2): transparently auto-extend expired `effort = 's'` claims up to
    // `MAX_CLAIM_EXTEND_COUNT` using `s_claim_window_ms` without entering grace hold.
    {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| from_db(db_err(e)))?;
        let auto_ext_res = (|| -> Result<(), TicketError> {
            let mut to_auto_extend: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT workspace_id, id
                         FROM tickets
                         WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?1
                           AND state IN ('claimed','in_progress')
                           AND effort_estimate = 's'
                           AND claim_paused_at IS NULL
                           AND claim_hold_at IS NULL
                           AND active_dispute_id IS NULL
                           AND claim_extended_count < ?2",
                    )
                    .map_err(|e| from_db(db_err(e)))?;
                let rows = stmt
                    .query_map(params![now, MAX_CLAIM_EXTEND_COUNT], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .map_err(|e| from_db(db_err(e)))?;
                for r in rows {
                    to_auto_extend.push(r.map_err(|e| from_db(db_err(e)))?);
                }
            }
            for (ws_id, tid) in &to_auto_extend {
                auto_extend_s_claim(conn, ws_id, tid, now)?;
            }
            Ok(())
        })();
        commit_or_rollback(conn, auto_ext_res)?;
    }

    // Stage 1 (I2-C.3): transition newly-expired active claims (not paused, not yet held,
    // and never extended) into grace hold instead of releasing/pending immediately.
    {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| from_db(db_err(e)))?;
        let hold_res = (|| -> Result<(), TicketError> {
            let mut to_hold: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT t.workspace_id, t.id
                         FROM tickets t
                         LEFT JOIN workspace_capability_policy p ON p.workspace_id = t.workspace_id
                         WHERE t.claim_expires_at IS NOT NULL AND t.claim_expires_at < ?1
                           AND t.state IN ('claimed','in_progress')
                           AND t.effort_estimate <> 's'
                           AND t.claim_paused_at IS NULL
                           AND t.claim_hold_at IS NULL
                           AND t.active_dispute_id IS NULL
                           AND (
                               (t.effort_estimate IN ('m','l') AND t.claim_extended_count < COALESCE(p.m_max_claim_extends, ?2))
                               OR (t.effort_estimate NOT IN ('m','l') AND t.claim_extended_count < ?3)
                           )",
                    )
                    .map_err(|e| from_db(db_err(e)))?;
                let rows = stmt
                    .query_map(
                        params![now, DEFAULT_M_MAX_CLAIM_EXTENDS, MAX_CLAIM_EXTEND_COUNT],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(|e| from_db(db_err(e)))?;
                for r in rows {
                    to_hold.push(r.map_err(|e| from_db(db_err(e)))?);
                }
            }
            let grace_exp = now.saturating_add(CLAIM_HOLD_GRACE_MS);
            for (ws_id, tid) in &to_hold {
                conn.execute(
                    "UPDATE tickets
                     SET claim_hold_at = ?1, claim_expires_at = ?2, updated_at = ?1
                     WHERE workspace_id = ?3 AND id = ?4 AND claim_hold_at IS NULL",
                    params![now, grace_exp, ws_id, tid],
                )
                .map_err(|e| from_db(db_err(e)))?;
                audit(
                    conn,
                    "system",
                    None,
                    "ticket.claim_hold",
                    Some(ws_id),
                    Some("ticket"),
                    Some(tid),
                    &serde_json::json!({
                        "reason": "claim_window_expired_entered_hold",
                        "grace_expires_at": grace_exp,
                    })
                    .to_string(),
                    now,
                )?;
            }
            Ok(())
        })();
        commit_or_rollback(conn, hold_res)?;
    }

    let mut virtual_expired: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT t.workspace_id, t.id
                 FROM tickets t
                 JOIN ticket_locks l ON l.workspace_id = t.workspace_id AND l.ticket_id = t.id
                 LEFT JOIN workspace_capability_policy p ON p.workspace_id = t.workspace_id
                 WHERE t.claim_expires_at IS NOT NULL AND t.claim_expires_at < ?1
                   AND t.state IN ('claimed','in_progress')
                   AND t.claim_paused_at IS NULL
                   AND t.active_dispute_id IS NULL
                   AND (
                       t.claim_hold_at IS NOT NULL
                       OR (t.effort_estimate IN ('m','l') AND t.claim_extended_count >= COALESCE(p.m_max_claim_extends, ?2))
                       OR (t.effort_estimate NOT IN ('m','l') AND t.claim_extended_count >= ?3)
                   )",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let rows = stmt
            .query_map(
                params![now, DEFAULT_M_MAX_CLAIM_EXTENDS, MAX_CLAIM_EXTEND_COUNT],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| from_db(db_err(e)))?;
        for r in rows {
            virtual_expired.push(r.map_err(|e| from_db(db_err(e)))?);
        }
    }
    let mut pending_count = 0u32;
    for (ws, tid) in virtual_expired {
        let cascaded = expire_virtual_session_to_pending(conn, &ws, &tid, now)?;
        pending_count += 1 + cascaded.len() as u32;
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let tx_res = (|| -> Result<(usize, usize), TicketError> {
        let mut expired_leases: Vec<(String, String)> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT t.workspace_id, t.id
                     FROM tickets t
                     LEFT JOIN workspace_capability_policy p ON p.workspace_id = t.workspace_id
                     WHERE t.claim_expires_at IS NOT NULL AND t.claim_expires_at < ?1
                       AND t.state IN ('claimed','in_progress')
                       AND t.claim_paused_at IS NULL
                       AND t.active_dispute_id IS NULL
                       AND (
                           t.claim_hold_at IS NOT NULL
                           OR (t.effort_estimate IN ('m','l') AND t.claim_extended_count >= COALESCE(p.m_max_claim_extends, ?2))
                           OR (t.effort_estimate NOT IN ('m','l') AND t.claim_extended_count >= ?3)
                       )",
                )
                .map_err(|e| from_db(db_err(e)))?;
            let rows = stmt
                .query_map(
                    params![now, DEFAULT_M_MAX_CLAIM_EXTENDS, MAX_CLAIM_EXTEND_COUNT],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| from_db(db_err(e)))?;
            for r in rows {
                expired_leases.push(r.map_err(|e| from_db(db_err(e)))?);
            }
        }
        for (ws_id, tid) in &expired_leases {
            audit(
                conn,
                "system",
                None,
                "ticket.lease_expired",
                Some(ws_id),
                Some("ticket"),
                Some(tid),
                r#"{"reason":"claim_lease_expired"}"#,
                now,
            )?;
        }
        let released = conn
            .execute(
                "UPDATE tickets SET state = 'open', owner_agent = NULL, mcp_session_id = NULL,
                     claim_expires_at = NULL, claim_hold_at = NULL, claim_extended_count = 0,
                     claim_paused_at = NULL, updated_at = ?1
                 WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?1
                   AND state IN ('claimed','in_progress')
                   AND claim_paused_at IS NULL
                   AND active_dispute_id IS NULL
                   AND (
                       claim_hold_at IS NOT NULL
                       OR (effort_estimate IN ('m','l') AND claim_extended_count >= COALESCE(
                           (SELECT p.m_max_claim_extends FROM workspace_capability_policy p WHERE p.workspace_id = tickets.workspace_id),
                           ?2
                       ))
                       OR (effort_estimate NOT IN ('m','l') AND claim_extended_count >= ?3)
                   )",
                params![now, DEFAULT_M_MAX_CLAIM_EXTENDS, MAX_CLAIM_EXTEND_COUNT],
            )
            .map_err(|e| from_db(db_err(e)))?;

        let mut expired_tickets: Vec<(String, String, Option<String>)> = Vec::new();
        {
            // AUD-D40-01 & F44/T-44.4: keep `blocked` tickets alive while another active ticket in
            // the same workspace still references them via `blocked_ticket_id`, and explicitly
            // protect `pending` tickets awaiting human commit parity review from `expires_at` cleanup.
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_id, id, blocked_ticket_id FROM tickets
                     WHERE expires_at IS NOT NULL AND expires_at < ?1
                       AND state IN ('open','blocked','cancelled')
                       AND NOT (state = 'pending' AND pending_reason = ?2)
                       AND NOT (
                           state = 'blocked'
                           AND EXISTS (
                               SELECT 1 FROM tickets active
                               WHERE active.workspace_id = tickets.workspace_id
                                 AND active.id <> tickets.id
                                 AND active.blocked_ticket_id = tickets.id
                                 AND active.state NOT IN ('done','cancelled')
                           )
                       )",
                )
                .map_err(|e| from_db(db_err(e)))?;
            let rows = stmt
                .query_map(params![now, PENDING_REASON_PARITY_REVIEW], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map_err(|e| from_db(db_err(e)))?;
            for r in rows {
                expired_tickets.push(r.map_err(|e| from_db(db_err(e)))?);
            }
        }
        let mut deleted = 0usize;
        if !expired_tickets.is_empty() {
            // Delete strictly the audited `expired_tickets` set (inside `BEGIN IMMEDIATE`) so a
            // paused `blocked_ticket_id` just restored to `open` is never deleted without audit
            // on the same tick.
            let mut del_stmt = conn
                .prepare("DELETE FROM tickets WHERE workspace_id = ?1 AND id = ?2")
                .map_err(|e| from_db(db_err(e)))?;
            for (ws_id, tid, blocked_id) in &expired_tickets {
                if let Some(bid) = blocked_id {
                    restore_paused_blocked_ticket(conn, ws_id, tid, bid, now)?;
                }
                audit(
                    conn,
                    "system",
                    None,
                    "ticket.expired_deleted",
                    Some(ws_id),
                    Some("ticket"),
                    Some(tid),
                    r#"{"reason":"expires_at_elapsed"}"#,
                    now,
                )?;
                deleted += del_stmt
                    .execute(params![ws_id, tid])
                    .map_err(|e| from_db(db_err(e)))?;
            }
        }
        Ok((released, deleted))
    })();
    let (released, deleted) = commit_or_rollback(conn, tx_res)?;
    Ok((
        pending_count + released as u32 + escalated.len() as u32,
        deleted as u32,
        escalated,
    ))
}

pub fn janitor_run(conn: &Connection, now: i64) -> Result<(u32, u32), TicketError> {
    let (released, deleted, _) = janitor_run_with_events(conn, now)?;
    Ok((released, deleted))
}

// ---------------------------------------------------------------- audit

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn audit_returning_id(
    conn: &Connection,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    workspace_id: Option<&str>,
    target_type: Option<&str>,
    target_id: Option<&str>,
    metadata_json: &str,
    now: i64,
) -> Result<String, DbError> {
    let id = new_id("a");
    conn.execute(
        "INSERT INTO audit_log (id, actor_type, actor_id, action, workspace_id, target_type, target_id, ip, metadata_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
        params![id, actor_type, actor_id, action, workspace_id, target_type, target_id, metadata_json, now],
    )
    .map(|_| id)
    // Append-only audit trail (T10): a write failure MUST NOT be swallowed —
    // the caller propagates it as part of the running operation.
    .map_err(|e| crate::db::map_sql_err(e, "audit_log"))
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn audit(
    conn: &Connection,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    workspace_id: Option<&str>,
    target_type: Option<&str>,
    target_id: Option<&str>,
    metadata_json: &str,
    now: i64,
) -> Result<(), DbError> {
    audit_returning_id(
        conn,
        actor_type,
        actor_id,
        action,
        workspace_id,
        target_type,
        target_id,
        metadata_json,
        now,
    )
    .map(|_| ())
}

/// Audited SRP waiver row loaded from `audit_log` (`action = 'srp.waiver_applied'`, `FR-18.8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketSrpWaiverAudit {
    pub id: String,
    pub actor_id: Option<String>,
    pub metadata_json: String,
    pub created_at: i64,
}

/// Count previously applied SRP waivers for `(workspace_id, ticket_id)` from `audit_log`
/// without requiring any schema migration (`v1-clean-8`).
pub fn count_ticket_srp_waivers(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
) -> Result<usize, DbError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_log
             WHERE workspace_id = ?1
               AND action = 'srp.waiver_applied'
               AND target_type = 'ticket'
               AND target_id = ?2",
            params![workspace_id, ticket_id],
            |r| r.get(0),
        )
        .map_err(|e| crate::db::map_sql_err(e, "audit_log"))?;
    Ok(count.max(0) as usize)
}

/// List audited SRP waivers applied to `(workspace_id, ticket_id)` newest first (`T-43.7`).
pub fn list_ticket_srp_waivers(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
) -> Result<Vec<TicketSrpWaiverAudit>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, actor_id, metadata_json, created_at
             FROM audit_log
             WHERE workspace_id = ?1
               AND action = 'srp.waiver_applied'
               AND target_type = 'ticket'
               AND target_id = ?2
             ORDER BY created_at DESC, id DESC
             LIMIT 50",
        )
        .map_err(|e| crate::db::map_sql_err(e, "audit_log"))?;
    let rows = stmt
        .query_map(params![workspace_id, ticket_id], |r| {
            Ok(TicketSrpWaiverAudit {
                id: r.get(0)?,
                actor_id: r.get(1)?,
                metadata_json: r.get(2)?,
                created_at: r.get(3)?,
            })
        })
        .map_err(|e| crate::db::map_sql_err(e, "audit_log"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| crate::db::map_sql_err(e, "audit_log"))?);
    }
    Ok(out)
}

// ---------------------------------------------------------------- tests
