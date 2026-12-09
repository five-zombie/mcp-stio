//! Ticket repository (T-1.5) + live plan (D23/T-1.9) + anti-livelock (D24/T-1.10)
//! + tool_calls + audit.
//!
//! All functions take `&Connection`; manual transactions via
//! `BEGIN IMMEDIATE`/`COMMIT` for atomic claims and transitions.
//! Workspace isolation: every query is filtered by `workspace_id`; composite FKs
//! prevent cross-workspace dependency/lock/refs/contracts.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use mcp_studio_core::tickets::{
    Actor, CurrentContract, EMERGENCY_REVIEW_WINDOW_MS, FileTarget,
    MAX_ACTIVE_EMERGENCY_PER_SESSION, MAX_VIRTUAL_SESSION_TTL_MS, MutationEvent, NoteCategory,
    NoticeKind, PropagationAction, ReadRow, RefRow, RequestUrgency, TicketCategory, TicketState,
    can_transition, plan_propagation, stale_refs,
};

pub type EscalatedEmergency = (String, String, Option<String>);

/// Short ID: prefix + 12 random hex bytes.
pub fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub const DEFAULT_WORKSPACE: &str = "ws-dev-0001";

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
    pub files_json: String,
    pub knowledge_refs_json: String,
    pub claim_expires_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub plan_version: i64,
    pub contract_mutations: i64,
    pub plan_frozen: bool,
    pub plan_frozen_reason: String,
    pub created_at: i64,
    pub updated_at: i64,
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
    RequestReviewPending {
        emergency_at: Option<i64>,
    },
    CreatorOwnershipLocked(String),
    DuplicateActiveBugfix {
        existing_ticket_id: String,
        state: String,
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
                "duplicate active bugfix ticket '{existing_ticket_id}' (state='{state}') already covers the same target"
            ),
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
    let id = new_id("t");
    let type_str = ticket_type.map(|t| t.as_str());
    conn.execute(
        "INSERT INTO tickets (id, workspace_id, plan_id, milestone, title, description, ticket_type, state, pending_reason,
             files_json, knowledge_refs_json, expires_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', '', ?8, ?9, ?10, ?11, ?11)",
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
            r#"{{"title":{},"ticket_type":{},"files":{},"knowledge_refs":{}}}"#,
            serde_json_string(title),
            type_str
                .map(serde_json_string)
                .unwrap_or_else(|| "null".into()),
            files_json,
            knowledge_refs_json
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

pub fn get_ticket(conn: &Connection, ws: &str, id: &str) -> Result<Option<Ticket>, TicketError> {
    conn.query_row(
        "SELECT id, workspace_id, plan_id, milestone, title, description, ticket_type, state, pending_reason, owner_agent,
                mcp_session_id, created_by_session_id, request_urgency, request_reason, request_evidence,
                blocked_ticket_id, emergency_at, files_json, knowledge_refs_json, claim_expires_at, expires_at,
                plan_version, contract_mutations, plan_frozen, plan_frozen_reason, created_at, updated_at
         FROM tickets WHERE workspace_id = ?1 AND id = ?2",
        params![ws, id],
        row_to_ticket,
    )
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
        files_json: row.get(17)?,
        knowledge_refs_json: row.get(18)?,
        claim_expires_at: row.get(19)?,
        expires_at: row.get(20)?,
        plan_version: row.get(21)?,
        contract_mutations: row.get(22)?,
        plan_frozen: row.get::<_, i64>(23)? != 0,
        plan_frozen_reason: row.get(24)?,
        created_at: row.get(25)?,
        updated_at: row.get(26)?,
    })
}

pub fn list_tickets(
    conn: &Connection,
    ws: &str,
    state: Option<&str>,
) -> Result<Vec<Ticket>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, plan_id, milestone, title, description, ticket_type, state, pending_reason, owner_agent,
                    mcp_session_id, created_by_session_id, request_urgency, request_reason, request_evidence,
                    blocked_ticket_id, emergency_at, files_json, knowledge_refs_json, claim_expires_at, expires_at,
                    plan_version, contract_mutations, plan_frozen, plan_frozen_reason, created_at, updated_at
             FROM tickets WHERE workspace_id = ?1 AND (?2 IS NULL OR state = ?2)
             ORDER BY created_at DESC LIMIT 500",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, state], row_to_ticket)
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Explicit ticket deletion with a permanent record in `audit_log` (D27),
/// restoring any `blocked_ticket_id` paused for this bugfix ticket (D40).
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
    bugfix_ticket_id: &str,
    blocked_id: &str,
    now: i64,
) -> Result<(), TicketError> {
    let Some(bt) = get_ticket(conn, ws, blocked_id)? else {
        return Ok(());
    };
    if bt.state != "blocked" || bt.pending_reason != format!("paused for bugfix {bugfix_ticket_id}")
    {
        return Ok(());
    }
    let mut next_state = "open";
    let mut restored_owner = bt.owner_agent.clone();
    let mut restored_session = bt.mcp_session_id.clone();
    let mut restored_lease = bt.claim_expires_at;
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
                restored_session = None;
                restored_lease = None;
            }
            Err(e) => return Err(e),
        }
    }
    conn.execute(
        "UPDATE tickets
         SET state = ?1, pending_reason = '', owner_agent = ?2, mcp_session_id = ?3,
             claim_expires_at = ?4, updated_at = ?5
         WHERE workspace_id = ?6 AND id = ?7",
        params![
            next_state,
            restored_owner,
            restored_session,
            restored_lease,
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
            "resolved_bugfix_ticket": bugfix_ticket_id,
            "restored_state": next_state,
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
    conn.execute(
        "UPDATE tickets SET state = ?1, pending_reason = ?2, owner_agent = ?3, mcp_session_id = ?4, updated_at = ?5
         WHERE workspace_id = ?6 AND id = ?7",
        params![to.as_str(), pending_reason, owner, session, now, ws, ticket_id],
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
        if actor == Actor::System {
            "system"
        } else {
            "oauth"
        },
        actor_id,
        "ticket.transition",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "from": from.as_str(), "to": to.as_str(), "reason": reason
        })
        .to_string(),
        now,
    )?;
    if matches!(to, TicketState::Done | TicketState::Cancelled) {
        // D40: restore any paused `blocked_ticket_id` owned by the creator after bugfix completes or cancels.
        if let Some(ref blocked_id) = t.blocked_ticket_id {
            restore_paused_blocked_ticket(conn, ws, ticket_id, blocked_id, now)?;
        }
    }
    if to == TicketState::Done {
        // Count of restored children is not needed by transition_inner; errors propagate via `?`.
        let _ = restore_unblocked_pending_children(conn, ws, ticket_id, now)?;
        // D40: close any remaining overlapping `requested`/`emergency` bugfix requests as `duplicate_resolved`.
        if t.ticket_type.as_deref() == Some("bugfix") {
            let done_targets = parse_ticket_files(&t.files_json);
            if !done_targets.is_empty() {
                let mut dup_stmt = conn
                    .prepare(
                        "SELECT id, files_json FROM tickets
                         WHERE workspace_id = ?1
                           AND id <> ?2
                           AND ticket_type = 'bugfix'
                           AND state IN ('requested','emergency')",
                    )
                    .map_err(|e| from_db(db_err(e)))?;
                let candidates: Vec<(String, String)> = dup_stmt
                    .query_map(params![ws, ticket_id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(|e| from_db(db_err(e)))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| from_db(db_err(e)))?;
                for (dup_id, dup_files) in candidates {
                    let dup_targets = parse_ticket_files(&dup_files);
                    if targets_overlap(&done_targets, &dup_targets) {
                        conn.execute(
                            "UPDATE tickets
                             SET state = 'cancelled', pending_reason = 'duplicate_resolved',
                                 emergency_at = NULL, updated_at = ?1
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
                                "duplicate_resolved: covered by completed bugfix ticket {ticket_id}"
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
            let _ = conn.execute_batch("ROLLBACK;");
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
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state == "requested" {
            return Err(TicketError::RequestReviewPending {
                emergency_at: t.emergency_at,
            });
        }
        if !matches!(t.state.as_str(), "open" | "emergency") {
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

        // D40 anti-self-locking: if this bugfix ticket specifies `blocked_ticket_id` currently
        // held by the same session, pause that ticket and release its locks before acquiring locks.
        if let Some(ref blocked_id) = t.blocked_ticket_id
            && let Some(bt) = get_ticket(conn, ws, blocked_id)?
            && matches!(bt.state.as_str(), "claimed" | "in_progress")
            && mcp_session_id.is_some()
            && bt.mcp_session_id.as_deref() == mcp_session_id
        {
            release_ticket_locks(conn, ws, blocked_id)?;
            conn.execute(
                "UPDATE tickets SET state = 'blocked', pending_reason = ?1, updated_at = ?2
                 WHERE workspace_id = ?3 AND id = ?4",
                params![
                    format!("paused for bugfix {ticket_id}"),
                    now,
                    ws,
                    blocked_id
                ],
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

        conn.execute(
            "UPDATE tickets SET state = 'claimed', owner_agent = ?1, mcp_session_id = ?2,
                 claim_expires_at = ?3, updated_at = ?4
             WHERE workspace_id = ?5 AND id = ?6 AND state IN ('open','emergency')",
            params![agent_id, mcp_session_id, now + lease_ms, now, ws, ticket_id],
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
            &serde_json::json!({ "mcp_session_id": mcp_session_id }).to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)
    })();
    commit_or_rollback(conn, result)
}

/// Parameters for creating a worker bugfix request (`ticket.request`, D40).
pub struct TicketRequestInput<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub reason: &'a str,
    pub evidence: &'a str,
    pub urgency: RequestUrgency,
    pub creator_session_id: &'a str,
    pub blocked_ticket_id: Option<&'a str>,
    pub files_json: &'a str,
    pub knowledge_refs_json: &'a str,
}

fn targets_overlap(a: &[FileTarget], b: &[FileTarget]) -> bool {
    for ta in a {
        for tb in b {
            if ta.path != tb.path {
                continue;
            }
            if ta.symbol.is_none() || tb.symbol.is_none() || ta.symbol == tb.symbol {
                return true;
            }
        }
    }
    false
}

/// Count active emergency requests/tickets (`requested` with `emergency` urgency OR `emergency`)
/// owned by `creator_session_id` in `ws` (max `MAX_ACTIVE_EMERGENCY_PER_SESSION = 5`, D40).
pub fn count_active_emergency_for_session(
    conn: &Connection,
    ws: &str,
    creator_session_id: &str,
) -> Result<u32, TicketError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tickets
             WHERE workspace_id = ?1
               AND created_by_session_id = ?2
               AND ((state = 'requested' AND request_urgency = 'emergency') OR state = 'emergency')",
            params![ws, creator_session_id],
            |r| r.get(0),
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

fn ensure_no_overlapping_active_bugfix(
    conn: &Connection,
    ws: &str,
    exclude_ticket_id: Option<&str>,
    req_targets: &[FileTarget],
) -> Result<(), TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, state, files_json FROM tickets
             WHERE workspace_id = ?1
               AND ticket_type = 'bugfix'
               AND (?2 IS NULL OR id <> ?2)
               AND state IN ('requested','emergency','open','claimed','in_progress')",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let active_bugs: Vec<(String, String, String)> = stmt
        .query_map(params![ws, exclude_ticket_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| from_db(db_err(e)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))?;
    for (eid, estate, efiles) in active_bugs {
        let existing_targets = parse_ticket_files(&efiles);
        if targets_overlap(req_targets, &existing_targets) {
            return Err(TicketError::DuplicateActiveBugfix {
                existing_ticket_id: eid,
                state: estate,
            });
        }
    }
    Ok(())
}

/// Create a worker bugfix request (`state = 'requested'`, `ticket_type = 'bugfix'`, D40).
/// - Deduplicates against any active `bugfix` ticket targeting the same `(path, symbol)`.
/// - Enforces max 5 active `emergency` tickets per `created_by_session_id`; `normal` is unlimited.
/// - Sets `emergency_at = now + 60_000` (1 minute) for `urgency = emergency`, else `NULL`.
pub fn create_ticket_request(
    conn: &Connection,
    ws: &str,
    input: &TicketRequestInput<'_>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let req_targets = parse_ticket_files(input.files_json);
        // 1. Deduplication check against active bugfix tickets targeting the same (path, symbol).
        ensure_no_overlapping_active_bugfix(conn, ws, None, &req_targets)?;

        // 2. Per-session quota for `emergency` urgency (5x max; `normal` is unlimited).
        let emergency_at = if input.urgency == RequestUrgency::Emergency {
            let active = count_active_emergency_for_session(conn, ws, input.creator_session_id)?;
            if active >= MAX_ACTIVE_EMERGENCY_PER_SESSION {
                return Err(TicketError::EmergencyQuotaExceeded {
                    active,
                    max: MAX_ACTIVE_EMERGENCY_PER_SESSION,
                });
            }
            Some(now.saturating_add(EMERGENCY_REVIEW_WINDOW_MS))
        } else {
            None
        };

        let id = new_id("t");
        conn.execute(
            "INSERT INTO tickets (
                id, workspace_id, plan_id, milestone, title, description, ticket_type,
                state, pending_reason, created_by_session_id, request_urgency, request_reason,
                request_evidence, blocked_ticket_id, emergency_at, files_json, knowledge_refs_json,
                created_at, updated_at
             ) VALUES (
                ?1, ?2, NULL, '', ?3, ?4, 'bugfix',
                'requested', '', ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12,
                ?13, ?13
             )",
            params![
                id,
                ws,
                input.title,
                input.description,
                input.creator_session_id,
                input.urgency.as_str(),
                input.reason,
                input.evidence,
                input.blocked_ticket_id,
                emergency_at,
                input.files_json,
                input.knowledge_refs_json,
                now,
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;

        insert_notice(
            conn,
            ws,
            &id,
            input.creator_session_id,
            "",
            NoticeKind::TicketRequested.as_str(),
            &format!(
                "bugfix request '{}' (urgency={}) submitted by session {}: {}",
                input.title,
                input.urgency.as_str(),
                input.creator_session_id,
                input.reason
            ),
            now,
        )?;

        audit(
            conn,
            "oauth",
            Some(input.creator_session_id),
            "ticket.request",
            Some(ws),
            Some("ticket"),
            Some(&id),
            &serde_json::json!({
                "title": input.title,
                "urgency": input.urgency.as_str(),
                "reason": input.reason,
                "blocked_ticket_id": input.blocked_ticket_id,
                "emergency_at": emergency_at,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, &id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator approves a `requested` ticket -> `open` (D40).
/// When `open_to_others == true`, clears `created_by_session_id = NULL`.
// maps 1:1 to request approval columns and audit actor metadata
#[allow(clippy::too_many_arguments)]
pub fn approve_ticket_request(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    open_to_others: bool,
    updated_files_json: Option<&str>,
    updated_knowledge_refs_json: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state != "requested" {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "open".into(),
            });
        }
        let next_creator = if open_to_others {
            None
        } else {
            t.created_by_session_id.clone()
        };
        let next_files = updated_files_json.unwrap_or(&t.files_json);
        let effective_targets = parse_ticket_files(next_files);
        ensure_no_overlapping_active_bugfix(conn, ws, Some(ticket_id), &effective_targets)?;
        let next_refs = updated_knowledge_refs_json.unwrap_or(&t.knowledge_refs_json);
        conn.execute(
            "UPDATE tickets
             SET state = 'open',
                 created_by_session_id = ?1,
                 emergency_at = NULL,
                 files_json = ?2,
                 knowledge_refs_json = ?3,
                 updated_at = ?4
             WHERE workspace_id = ?5 AND id = ?6",
            params![next_creator, next_files, next_refs, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        conn.execute(
            "UPDATE ticket_notices SET state = 'acked'
             WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'ticket_requested' AND state = 'pending'",
            params![ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.approve_request",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "open_to_others": open_to_others,
                "created_by_session_id": next_creator,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator rejects a `requested` ticket -> `cancelled` with mandatory `reason` (D40).
pub fn reject_ticket_request(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    reason: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state != "requested" {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "cancelled".into(),
            });
        }
        conn.execute(
            "UPDATE tickets
             SET state = 'cancelled', emergency_at = NULL, updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        conn.execute(
            "UPDATE ticket_notices SET state = 'acked'
             WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'ticket_requested' AND state = 'pending'",
            params![ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        insert_notice(
            conn,
            ws,
            ticket_id,
            actor_id.unwrap_or("lead"),
            "",
            NoticeKind::TicketRequestRejected.as_str(),
            &format!("bugfix request rejected: {reason}"),
            now,
        )?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.reject_request",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({ "reason": reason }).to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator releases creator ownership (`created_by_session_id = NULL`)
/// so the ticket becomes open to all workers (D40).
pub fn release_ticket_ownership(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    reason: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if matches!(t.state.as_str(), "done" | "cancelled") {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "open".into(),
            });
        }
        let prev_creator = t.created_by_session_id.clone();
        if matches!(
            t.state.as_str(),
            "requested" | "emergency" | "open" | "claimed"
        ) {
            release_ticket_locks(conn, ws, ticket_id)?;
            conn.execute(
                "UPDATE tickets
                 SET state = 'open',
                     created_by_session_id = NULL,
                     owner_agent = NULL,
                     mcp_session_id = NULL,
                     claim_expires_at = NULL,
                     emergency_at = NULL,
                     updated_at = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![now, ws, ticket_id],
            )
            .map_err(|e| from_db(db_err(e)))?;
        } else if t.state == "review" {
            conn.execute(
                "UPDATE tickets
                 SET created_by_session_id = NULL,
                     owner_agent = NULL,
                     mcp_session_id = NULL,
                     emergency_at = NULL,
                     updated_at = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![now, ws, ticket_id],
            )
            .map_err(|e| from_db(db_err(e)))?;
        } else {
            conn.execute(
                "UPDATE tickets
                 SET created_by_session_id = NULL,
                     emergency_at = NULL,
                     updated_at = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![now, ws, ticket_id],
            )
            .map_err(|e| from_db(db_err(e)))?;
        }
        conn.execute(
            "UPDATE ticket_notices SET state = 'acked'
             WHERE workspace_id = ?1 AND ticket_id = ?2
               AND kind IN ('ticket_requested','ticket_emergency') AND state = 'pending'",
            params![ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.release_ownership",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "previous_creator_session_id": prev_creator,
                "reason": reason,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Promote all `requested` tickets with `request_urgency = 'emergency'` whose 1-minute
/// review window (`emergency_at <= now`) has elapsed to `state = 'emergency'` (D40).
/// Returns `(workspace_id, ticket_id, created_by_session_id)` for each escalated ticket.
pub fn escalate_due_emergency_requests(
    conn: &Connection,
    now: i64,
) -> Result<Vec<EscalatedEmergency>, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let mut due: Vec<(String, String, Option<String>, String)> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_id, id, created_by_session_id, title
                     FROM tickets
                     WHERE state = 'requested'
                       AND request_urgency = 'emergency'
                       AND emergency_at IS NOT NULL
                       AND emergency_at <= ?1",
                )
                .map_err(|e| from_db(db_err(e)))?;
            let rows = stmt
                .query_map(params![now], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(|e| from_db(db_err(e)))?;
            for r in rows {
                due.push(r.map_err(|e| from_db(db_err(e)))?);
            }
        }

        let mut escalated = Vec::with_capacity(due.len());
        for (ws, tid, creator_sid, title) in due {
            conn.execute(
                "UPDATE tickets SET state = 'emergency', updated_at = ?1
                 WHERE workspace_id = ?2 AND id = ?3 AND state = 'requested'",
                params![now, &ws, &tid],
            )
            .map_err(|e| from_db(db_err(e)))?;
            conn.execute(
                "UPDATE ticket_notices SET state = 'acked'
                 WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'ticket_requested' AND state = 'pending'",
                params![&ws, &tid],
            )
            .map_err(|e| from_db(db_err(e)))?;
            insert_notice(
                conn,
                &ws,
                &tid,
                "system",
                "",
                NoticeKind::TicketEmergency.as_str(),
                &format!(
                    "ticket '{title}' escalated to emergency after 1-minute lead review timeout; creator session may claim and resolve it immediately"
                ),
                now,
            )?;
            audit(
                conn,
                "system",
                None,
                "ticket.emergency_escalated",
                Some(&ws),
                Some("ticket"),
                Some(&tid),
                &serde_json::json!({
                    "created_by_session_id": creator_sid,
                    "reason": "lead_review_timeout_60s",
                })
                .to_string(),
                now,
            )?;
            escalated.push((ws, tid, creator_sid));
        }
        Ok(escalated)
    })();
    commit_or_rollback(conn, result)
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
    let n = conn
        .execute(
            "UPDATE tickets SET claim_expires_at = ?1, updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3 AND owner_agent = ?4
               AND state IN ('claimed','in_progress')",
            params![now + lease_ms, ws, ticket_id, agent_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n > 0)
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
                 claim_expires_at = NULL, updated_at = ?1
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
        acquire_manifest_locks(conn, ws, ticket_id, &t.files_json)?;
        conn.execute(
            "UPDATE tickets SET state = 'claimed', pending_reason = '', owner_agent = ?1,
                 mcp_session_id = COALESCE(?2, mcp_session_id),
                 claim_expires_at = ?3, updated_at = ?4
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

/// Janitor (D16, D28, D40):
/// 1. Escalates due `emergency`-urgency requests (> 1 minute without Lead review) to `emergency`.
/// 2. Expired virtual sessions (active `ticket_locks`) are moved to `pending` (`expired`) + reference cascade.
/// 3. Expired regular claims are released back to `open`.
/// 4. Expired tickets in `open`/`blocked`/`cancelled` state are deleted with audit.
pub fn janitor_run_with_events(
    conn: &Connection,
    now: i64,
) -> Result<(u32, u32, Vec<EscalatedEmergency>), TicketError> {
    let escalated = escalate_due_emergency_requests(conn, now)?;
    let mut virtual_expired: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT t.workspace_id, t.id
                 FROM tickets t
                 JOIN ticket_locks l ON l.workspace_id = t.workspace_id AND l.ticket_id = t.id
                 WHERE t.claim_expires_at IS NOT NULL AND t.claim_expires_at < ?1
                   AND t.state IN ('claimed','in_progress')",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let rows = stmt
            .query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))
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
                    "SELECT workspace_id, id FROM tickets
                     WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?1
                       AND state IN ('claimed','in_progress')",
                )
                .map_err(|e| from_db(db_err(e)))?;
            let rows = stmt
                .query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))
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
                "UPDATE tickets SET state = 'open', owner_agent = NULL, mcp_session_id = NULL, claim_expires_at = NULL, updated_at = ?1
                 WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?1
                   AND state IN ('claimed','in_progress')",
                params![now],
            )
            .map_err(|e| from_db(db_err(e)))?;

        let mut expired_tickets: Vec<(String, String, Option<String>)> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_id, id, blocked_ticket_id FROM tickets
                     WHERE expires_at IS NOT NULL AND expires_at < ?1
                       AND state IN ('open','blocked','cancelled')",
                )
                .map_err(|e| from_db(db_err(e)))?;
            let rows = stmt
                .query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| from_db(db_err(e)))?;
            for r in rows {
                expired_tickets.push(r.map_err(|e| from_db(db_err(e)))?);
            }
        }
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
        }
        let deleted = conn
            .execute(
                "DELETE FROM tickets
                 WHERE expires_at IS NOT NULL AND expires_at < ?1
                   AND state IN ('open','blocked','cancelled')",
                params![now],
            )
            .map_err(|e| from_db(db_err(e)))?;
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

// ---------------------------------------------------------------- dependency & lock

pub fn add_dependency(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    depends_on_id: &str,
) -> Result<(), TicketError> {
    if ticket_id == depends_on_id {
        return Err(TicketError::Duplicate(
            "dependency siklus: self-reference".into(),
        ));
    }
    // Cycle check: DFS from depends_on_id; reaching ticket_id means a cycle.
    if has_path(conn, ws, depends_on_id, ticket_id)? {
        return Err(TicketError::Duplicate("dependency cycle detected".into()));
    }
    conn.execute(
        "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
         VALUES (?1, ?2, ?3)",
        params![ws, ticket_id, depends_on_id],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("duplicate or cross-workspace dependency".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

/// DFS: is there a dependency path from `from` to `target`.
fn has_path(conn: &Connection, ws: &str, from: &str, target: &str) -> Result<bool, TicketError> {
    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![from.to_string()];
    while let Some(cur) = stack.pop() {
        if cur == target {
            return Ok(true);
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        let mut stmt = conn
            .prepare(
                "SELECT depends_on_id FROM ticket_dependencies
                 WHERE workspace_id = ?1 AND ticket_id = ?2",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let nexts: Vec<String> = stmt
            .query_map(params![ws, cur], |r| r.get(0))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;
        stack.extend(nexts);
    }
    Ok(false)
}

pub fn parse_ticket_files(files_json: &str) -> Vec<FileTarget> {
    serde_json::from_str::<Vec<FileTarget>>(files_json).unwrap_or_default()
}

/// Eagerly acquire `ticket_locks` for every entry in `files_json` inside an active transaction.
pub fn acquire_manifest_locks(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    files_json: &str,
) -> Result<(), TicketError> {
    for target in parse_ticket_files(files_json) {
        let sym = target.symbol.as_deref().unwrap_or("");
        add_lock(conn, ws, ticket_id, &target.path, sym)?;
    }
    Ok(())
}

pub fn add_lock(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    path: &str,
    symbol: &str,
) -> Result<(), TicketError> {
    // Reject mixed whole-file vs symbol-level conflicts across different tickets:
    // - Whole-file lock (`symbol == ""`) conflicts with ANY existing lock on `path` by another ticket.
    // - Symbol lock (`symbol != ""`) conflicts with a whole-file lock (`""`) or the same `symbol` by another ticket.
    let conflict_holder: Option<(String, String)> = if symbol.is_empty() {
        conn.query_row(
            "SELECT ticket_id, symbol FROM ticket_locks
             WHERE workspace_id = ?1 AND path = ?2 AND ticket_id != ?3
             LIMIT 1",
            params![ws, path, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?
    } else {
        conn.query_row(
            "SELECT ticket_id, symbol FROM ticket_locks
             WHERE workspace_id = ?1 AND path = ?2 AND symbol IN ('', ?3) AND ticket_id != ?4
             LIMIT 1",
            params![ws, path, symbol, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?
    };

    if let Some((holder_tid, holder_sym)) = conflict_holder {
        let label = if holder_sym.is_empty() {
            path.to_string()
        } else {
            format!("{path}#{holder_sym}")
        };
        return Err(TicketError::Duplicate(format!(
            "lock '{label}' is already held by ticket '{holder_tid}'"
        )));
    }

    conn.execute(
        "INSERT OR IGNORE INTO ticket_locks (workspace_id, ticket_id, path, symbol) VALUES (?1, ?2, ?3, ?4)",
        params![ws, ticket_id, path, symbol],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => TicketError::Duplicate(format!(
                "lock '{path}#{symbol}' is already held by another ticket"
            )),
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

// ---------------------------------------------------------------- contracts & references (D23)

/// Set/change the symbol contract. Bumps `plan_version` + `contract_mutations`
/// ticket. Caller must check budget/frozen first (see `check_contract_budget`).
/// Contract mutation payload. An empty `public_hash` means not yet AST-validated.
pub struct ContractWrite<'a> {
    pub symbol: &'a str,
    pub kind: &'a str,
    pub signature_json: &'a str,
    pub public_hash: &'a str,
}

pub fn upsert_contract(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
    kind: &str,
    signature_json: &str,
    now: i64,
) -> Result<Contract, TicketError> {
    let write = ContractWrite {
        symbol,
        kind,
        signature_json,
        public_hash: "",
    };
    upsert_contract_inner(conn, ws, ticket_id, &write, now)
}

/// Upsert a contract from the AST: bumps version **and** stores `public_hash`.
/// Semantic gate (internal refactor without bump) is handled by the caller via
/// `contract_hash_unchanged` (D24 #3).
pub fn upsert_contract_hashed(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    upsert_contract_inner(conn, ws, ticket_id, write, now)
}

fn upsert_contract_inner(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    // Three writes (contract, plan_version/mutation, audit) must be atomic: a failure
    // in the middle must not leave a contract updated without audit/version.
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| from_db(db_err(e)))?;
    let contract = upsert_contract_tx(&tx, ws, ticket_id, write, now)?;
    tx.commit().map_err(|e| from_db(db_err(e)))?;
    Ok(contract)
}

/// Contract upsert + audit core without transaction management. Used by
/// `upsert_contract_inner` and `commit_contract_change` (upsert + propagation
/// in one transaction; F2c).
fn upsert_contract_tx(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    conn.execute(
        "INSERT INTO ticket_contracts
             (workspace_id, ticket_id, symbol, kind, signature_json, public_hash, version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
         ON CONFLICT (workspace_id, ticket_id, symbol)
         DO UPDATE SET kind = ?4, signature_json = ?5, public_hash = ?6, version = version + 1",
        params![
            ws,
            ticket_id,
            write.symbol,
            write.kind,
            write.signature_json,
            write.public_hash
        ],
    )
    .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE tickets SET plan_version = plan_version + 1,
             contract_mutations = contract_mutations + 1, updated_at = ?1
         WHERE workspace_id = ?2 AND id = ?3",
        params![now, ws, ticket_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "oauth",
        None,
        "ticket.contract_changed",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "symbol": write.symbol,
            "kind": write.kind,
            "triggered_by": last_contract_mutator(conn, ws, ticket_id)?,
        })
        .to_string(),
        now,
    )?;
    let contract =
        get_contract(conn, ws, ticket_id, write.symbol)?.ok_or(TicketError::ContractNotFound)?;
    Ok(contract)
}

/// The ticket that last changed the contract other than `ticket_id` — used as
/// `triggered_by` by the ping-pong breaker (D24). Detection is based on audit history
/// (not notices, which can be acked before an agent mutates): a mutation
/// rapid alternation between two tickets = ping-pong indication.
fn last_contract_mutator(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Option<String>, TicketError> {
    conn.query_row(
        "SELECT target_id FROM audit_log
         WHERE workspace_id = ?1 AND action = 'ticket.contract_changed'
           AND target_id IS NOT NULL AND target_id != ?2
         ORDER BY created_at DESC, rowid DESC LIMIT 1",
        params![ws, ticket_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

/// True when the symbol contract is already stored with the same `public_hash` —
/// basis of the semantic AST gate (D24 #3): an internal refactor does not bump the version.
pub fn contract_hash_unchanged(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
    public_hash: &str,
) -> Result<bool, TicketError> {
    if public_hash.is_empty() {
        return Ok(false);
    }
    match get_contract(conn, ws, ticket_id, symbol)? {
        Some(c) => Ok(c.public_hash == public_hash),
        None => Ok(false),
    }
}

pub fn get_contract(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
) -> Result<Option<Contract>, TicketError> {
    conn.query_row(
        "SELECT ticket_id, symbol, kind, signature_json, version, public_hash
         FROM ticket_contracts WHERE workspace_id = ?1 AND ticket_id = ?2 AND symbol = ?3",
        params![ws, ticket_id, symbol],
        |r| {
            Ok(Contract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                kind: r.get(2)?,
                signature_json: r.get(3)?,
                version: r.get(4)?,
                public_hash: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

pub fn list_contracts(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<Contract>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT ticket_id, symbol, kind, signature_json, version, public_hash
             FROM ticket_contracts WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY symbol",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(Contract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                kind: r.get(2)?,
                signature_json: r.get(3)?,
                version: r.get(4)?,
                public_hash: r.get(5)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// CURRENT contract version for all refs owned by the ticket — used
/// `base_versions` stale check (D24).
pub fn current_contract_versions_for_refs(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<CurrentContract>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ref_ticket_id, r.symbol, COALESCE(c.version, 1)
             FROM ticket_refs r
             LEFT JOIN ticket_contracts c
               ON c.workspace_id = r.workspace_id
              AND c.ticket_id = r.ref_ticket_id
              AND c.symbol = r.symbol
             WHERE r.workspace_id = ?1 AND r.ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(CurrentContract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                version: r.get(2)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Add a usage reference; baseline = current version of the target contract.
pub fn add_ref(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    ref_ticket_id: &str,
    symbol: &str,
    note: &str,
    now: i64,
) -> Result<(), TicketError> {
    if ticket_id == ref_ticket_id {
        return Err(TicketError::Duplicate(
            "self-reference is not meaningful".into(),
        ));
    }
    let baseline = get_ticket(conn, ws, ref_ticket_id)?
        .ok_or(TicketError::NotFound)?
        .plan_version;
    conn.execute(
        "INSERT INTO ticket_refs (workspace_id, ticket_id, ref_ticket_id, symbol, baseline_version, note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ws, ticket_id, ref_ticket_id, symbol, baseline, note],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("duplicate or cross-workspace ref".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    audit(
        conn,
        "oauth",
        None,
        "ticket.ref_added",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({ "ref": ref_ticket_id, "symbol": symbol, "baseline": baseline })
            .to_string(),
        now,
    )?;
    Ok(())
}

/// Read edge (D23): record a read; last_version = plan_version of the read ticket.
pub fn record_read(
    conn: &Connection,
    ws: &str,
    reader_ticket: &str,
    read_ticket: &str,
    now: i64,
) -> Result<(), TicketError> {
    let version = get_ticket(conn, ws, read_ticket)?
        .map(|t| t.plan_version)
        .ok_or(TicketError::NotFound)?;
    conn.execute(
        "INSERT INTO ticket_reads (workspace_id, reader_ticket, read_ticket, last_version, read_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (workspace_id, reader_ticket, read_ticket)
         DO UPDATE SET last_version = ?4, read_at = ?5",
        params![ws, reader_ticket, read_ticket, version, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(())
}

// ---------------------------------------------------------------- propagation (D23)

/// Outgoing refs owned by the ticket (consumer → target) with consumer state.
pub fn refs_of(conn: &Connection, ws: &str, ticket_id: &str) -> Result<Vec<RefRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ticket_id, r.ref_ticket_id, r.symbol, r.baseline_version, t2.state
             FROM ticket_refs r
             JOIN tickets t2 ON t2.workspace_id = r.workspace_id AND t2.id = r.ticket_id
             WHERE r.workspace_id = ?1 AND r.ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            let state: String = r.get(4)?;
            Ok(RefRow {
                ticket_id: r.get(0)?,
                ref_ticket_id: r.get(1)?,
                symbol: r.get(2)?,
                baseline_version: r.get(3)?,
                consumer_state: TicketState::parse(&state).unwrap_or(TicketState::Open),
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Incoming refs to the target ticket — who references this ticket
/// (used by live-plan propagation, D23).
pub fn refs_to(
    conn: &Connection,
    ws: &str,
    target_ticket_id: &str,
) -> Result<Vec<RefRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ticket_id, r.ref_ticket_id, r.symbol, r.baseline_version, t2.state
             FROM ticket_refs r
             JOIN tickets t2 ON t2.workspace_id = r.workspace_id AND t2.id = r.ticket_id
             WHERE r.workspace_id = ?1 AND r.ref_ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, target_ticket_id], |r| {
            let state: String = r.get(4)?;
            Ok(RefRow {
                ticket_id: r.get(0)?,
                ref_ticket_id: r.get(1)?,
                symbol: r.get(2)?,
                baseline_version: r.get(3)?,
                consumer_state: TicketState::parse(&state).unwrap_or(TicketState::Open),
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Incoming read edges to the target ticket (who has read it).
pub fn readers_of(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<ReadRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT reader_ticket, read_ticket, last_version
             FROM ticket_reads WHERE workspace_id = ?1 AND read_ticket = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(ReadRow {
                reader_ticket: r.get(0)?,
                read_ticket: r.get(1)?,
                last_version: r.get(2)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Execute propagation actions produced by `core::plan_propagation`.
pub fn apply_propagation(
    conn: &Connection,
    ws: &str,
    changed_ticket: &str,
    changed_symbol: &str,
    new_version: i64,
    actions: &[PropagationAction],
    now: i64,
) -> Result<(), TicketError> {
    for action in actions {
        match action {
            PropagationAction::Notify {
                ticket_id,
                kind,
                message,
            } => {
                insert_notice(
                    conn,
                    ws,
                    ticket_id,
                    changed_ticket,
                    changed_symbol,
                    kind.as_str(),
                    message,
                    now,
                )?;
            }
            PropagationAction::MarkUnfinished { ticket_id, reason } => {
                // system sets unfinished (from review/done) + notice
                transition_inner(
                    conn,
                    ws,
                    ticket_id,
                    TicketState::Unfinished,
                    Actor::System,
                    None,
                    reason,
                    now,
                )?;
                insert_notice(
                    conn,
                    ws,
                    ticket_id,
                    changed_ticket,
                    changed_symbol,
                    NoticeKind::UnfinishedSet.as_str(),
                    reason,
                    now,
                )?;
            }
        }
    }
    audit(
        conn,
        "system",
        None,
        "ticket.propagation",
        Some(ws),
        Some("ticket"),
        Some(changed_ticket),
        &serde_json::json!({ "symbol": changed_symbol, "new_version": new_version, "actions": actions.len() }).to_string(),
        now,
    )?;
    Ok(())
}

// ---------------------------------------------------------------- commit contract (F2c)

/// Commit a ticket contract change in **one transaction**: upsert contract +
/// audit + propagation (notice/`unfinished`) to users. Closes the audit
/// F2c: a failure between upsert and propagation can no longer bump the
/// version without a notice — both are atomic.
///
/// Returns the resulting contract and the number of propagation actions (notice + unfinished).
pub fn commit_contract_change(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<(Contract, usize), TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let contract = upsert_contract_tx(conn, ws, ticket_id, write, now)?;
        let plan_version = get_ticket(conn, ws, ticket_id)?
            .ok_or(TicketError::NotFound)?
            .plan_version;
        let refs = refs_to(conn, ws, ticket_id)?;
        let readers = readers_of(conn, ws, ticket_id)?;
        let actions = plan_propagation(
            ticket_id,
            write.symbol,
            plan_version as u32,
            &refs,
            &readers,
        );
        apply_propagation(
            conn,
            ws,
            ticket_id,
            write.symbol,
            plan_version,
            &actions,
            now,
        )?;
        Ok((contract, actions.len()))
    })();
    commit_or_rollback(conn, result)
}

// ---------------------------------------------------------------- notice

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
fn insert_notice(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    from_ticket: &str,
    symbol: &str,
    kind: &str,
    message: &str,
    now: i64,
) -> Result<String, TicketError> {
    let id = new_id("n");
    conn.execute(
        "INSERT INTO ticket_notices (id, workspace_id, ticket_id, from_ticket, symbol, kind, message, state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
        params![id, ws, ticket_id, from_ticket, symbol, kind, message, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(id)
}

/// Public escalation (D24): `conflict_escalation` notice for the planner.
#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub fn insert_notice_public(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    from_ticket: &str,
    symbol: &str,
    kind: &str,
    message: &str,
    now: i64,
) -> Result<String, TicketError> {
    insert_notice(conn, ws, ticket_id, from_ticket, symbol, kind, message, now)
}

/// Pending notices for a set of tickets (piggybacked on tool responses).
pub fn pending_notices(
    conn: &Connection,
    ws: &str,
    ticket_ids: &[String],
) -> Result<Vec<Notice>, TicketError> {
    if ticket_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = ticket_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT id, ticket_id, from_ticket, symbol, kind, message, state, created_at
         FROM ticket_notices
         WHERE workspace_id = ? AND ticket_id IN ({placeholders}) AND state = 'pending'
         ORDER BY created_at LIMIT 50"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let mut idx_params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(ws.to_string())];
    for t in ticket_ids {
        idx_params.push(Box::new(t.clone()));
    }
    let refs: Vec<&dyn rusqlite::ToSql> = idx_params.iter().map(|b| b.as_ref()).collect();
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            Ok(Notice {
                id: r.get(0)?,
                ticket_id: r.get(1)?,
                from_ticket: r.get(2)?,
                symbol: r.get(3)?,
                kind: r.get(4)?,
                message: r.get(5)?,
                state: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Ack: the agent re-reads the target ticket plan → the ref baseline is updated to the
/// latest version and related notices are acked.
pub fn ack_by_reading(
    conn: &Connection,
    ws: &str,
    reader_ticket: &str,
    read_ticket: &str,
    now: i64,
) -> Result<u32, TicketError> {
    let version = get_ticket(conn, ws, read_ticket)?
        .ok_or(TicketError::NotFound)?
        .plan_version;
    record_read(conn, ws, reader_ticket, read_ticket, now)?;
    let n = conn
        .execute(
            "UPDATE ticket_notices SET state = 'acked'
             WHERE workspace_id = ?1 AND ticket_id = ?2 AND from_ticket = ?3 AND state = 'pending'",
            params![ws, reader_ticket, read_ticket],
        )
        .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE ticket_refs SET baseline_version = ?1
         WHERE workspace_id = ?2 AND ticket_id = ?3 AND ref_ticket_id = ?4",
        params![version, ws, reader_ticket, read_ticket],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

// ---------------------------------------------------------------- operator notes (D27)

/// Add a correction / *early-action* note from the dashboard operator and insert
/// `ticket_notices` (`kind = 'operator_note'`, `state = 'pending'`) for instant piggyback.
pub fn add_ticket_note(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    author: &str,
    category: NoteCategory,
    note: &str,
    now: i64,
) -> Result<(TicketNote, String), TicketError> {
    if get_ticket(conn, ws, ticket_id)?.is_none() {
        return Err(TicketError::NotFound);
    }
    let id = new_id("tn");
    conn.execute(
        "INSERT INTO ticket_notes (id, workspace_id, ticket_id, author, category, note, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, ws, ticket_id, author, category.as_str(), note, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    let notice_id = insert_notice(
        conn,
        ws,
        ticket_id,
        "operator",
        category.as_str(),
        NoticeKind::OperatorNote.as_str(),
        note,
        now,
    )?;
    audit(
        conn,
        "user",
        Some(author),
        "ticket.note_added",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "note_id": id,
            "category": category.as_str(),
        })
        .to_string(),
        now,
    )?;
    let saved = TicketNote {
        id,
        workspace_id: ws.to_string(),
        ticket_id: ticket_id.to_string(),
        author: author.to_string(),
        category: category.as_str().to_string(),
        note: note.to_string(),
        acked_by_agent: None,
        acked_at: None,
        created_at: now,
    };
    Ok((saved, notice_id))
}

pub fn list_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<TicketNote>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, ticket_id, author, category, note,
                    acked_by_agent, acked_at, created_at
             FROM ticket_notes
             WHERE workspace_id = ?1 AND ticket_id = ?2
             ORDER BY created_at ASC",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(TicketNote {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                ticket_id: r.get(2)?,
                author: r.get(3)?,
                category: r.get(4)?,
                note: r.get(5)?,
                acked_by_agent: r.get(6)?,
                acked_at: r.get(7)?,
                created_at: r.get(8)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Unacked operator notes for a set of tickets (piggyback `_operator_notes`).
pub fn pending_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_ids: &[String],
) -> Result<Vec<TicketNote>, TicketError> {
    if ticket_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = ticket_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT id, workspace_id, ticket_id, author, category, note,
                acked_by_agent, acked_at, created_at
         FROM ticket_notes
         WHERE workspace_id = ? AND ticket_id IN ({placeholders}) AND acked_at IS NULL
         ORDER BY created_at ASC LIMIT 50"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let mut idx_params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(ws.to_string())];
    for t in ticket_ids {
        idx_params.push(Box::new(t.clone()));
    }
    let refs: Vec<&dyn rusqlite::ToSql> = idx_params.iter().map(|b| b.as_ref()).collect();
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            Ok(TicketNote {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                ticket_id: r.get(2)?,
                author: r.get(3)?,
                category: r.get(4)?,
                note: r.get(5)?,
                acked_by_agent: r.get(6)?,
                acked_at: r.get(7)?,
                created_at: r.get(8)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Auto-acknowledge operator notes when an agent calls `ticket.read`.
pub fn ack_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
) -> Result<u32, TicketError> {
    let n = conn
        .execute(
            "UPDATE ticket_notes SET acked_by_agent = ?1, acked_at = ?2
             WHERE workspace_id = ?3 AND ticket_id = ?4 AND acked_at IS NULL",
            params![agent_id, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE ticket_notices SET state = 'acked'
         WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'operator_note' AND state = 'pending'",
        params![ws, ticket_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

// ---------------------------------------------------------------- anti-livelock (D24)

/// Check budget + frozen before a contract mutation. Error = `ERR_CONTRACT_FROZEN`.
pub fn check_contract_budget(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    max_mutations: u32,
) -> Result<(), TicketError> {
    let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
    if t.plan_frozen {
        return Err(TicketError::Frozen(format!(
            "ERR_CONTRACT_FROZEN: plan frozen ({})",
            t.plan_frozen_reason
        )));
    }
    if t.contract_mutations >= max_mutations as i64 {
        conn.execute(
            "UPDATE tickets SET plan_frozen = 1,
                 plan_frozen_reason = 'budget exhausted', updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now_ts(), ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        return Err(TicketError::Frozen(format!(
            "ERR_CONTRACT_FROZEN: Mutation budget ({}/{}) exhausted. Implement internal logic to satisfy the final signature, or call escalate_to_architect.",
            t.contract_mutations, max_mutations
        )));
    }
    Ok(())
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Ping-pong detector: read mutation history from audit within a time window.
pub fn recent_contract_mutations(
    conn: &Connection,
    ws: &str,
    window_ms: i64,
    now: i64,
) -> Result<Vec<MutationEvent>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT target_id, metadata_json, created_at FROM audit_log
             WHERE workspace_id = ?1 AND action = 'ticket.contract_changed'
               AND created_at > ?2
             ORDER BY created_at DESC LIMIT 200",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![ws, now - window_ms], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(db_err)?;
    let mut events = Vec::new();
    for row in rows {
        let (target_id, meta, at): (Option<String>, String, i64) = row.map_err(db_err)?;
        let v: serde_json::Value = serde_json::from_str(&meta).unwrap_or(serde_json::json!({}));
        let triggered_by = v
            .get("triggered_by")
            .and_then(|x| x.as_str())
            .map(String::from);
        if let Some(tid) = target_id {
            events.push(MutationEvent {
                ticket_id: tid,
                triggered_by,
                at_ms: at,
            });
        }
    }
    Ok(events)
}

/// Ping-pong: freeze both tickets + escalation notice.
pub fn freeze_ping_pong(
    conn: &Connection,
    ws: &str,
    a: &str,
    b: &str,
    now: i64,
) -> Result<(), TicketError> {
    for t in [a, b] {
        conn.execute(
            "UPDATE tickets SET plan_frozen = 1,
                 plan_frozen_reason = 'ping_pong_conflict', updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, t],
        )
        .map_err(|e| from_db(db_err(e)))?;
        insert_notice(
            conn,
            ws,
            t,
            if t == a { b } else { a },
            "",
            NoticeKind::ConflictEscalation.as_str(),
            &format!(
                "ping-pong detected between {a} and {b}: both frozen; escalate to planner/parent ticket"
            ),
            now,
        )?;
    }
    audit(
        conn,
        "system",
        None,
        "ticket.ping_pong_frozen",
        Some(ws),
        Some("ticket"),
        Some(a),
        &serde_json::json!({ "pair": [a, b] }).to_string(),
        now,
    )?;
    Ok(())
}

/// Commit stale check (D24): compare agent `base_versions` against actual contracts.
pub fn commit_stale_check(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    base_versions: &[(String, i64)],
) -> Result<Vec<serde_json::Value>, TicketError> {
    let current = current_contract_versions_for_refs(conn, ws, ticket_id)?;
    let mut claimed = mcp_studio_core::tickets::HashMapLike::new();
    for (tid, ver) in base_versions {
        claimed.insert(tid, *ver as u32);
    }
    let stale = stale_refs(&claimed, &current);
    Ok(stale.iter().map(|s| s.to_json()).collect())
}

// ---------------------------------------------------------------- tool_calls (T-1.2/T-1.4)

pub fn insert_tool_call(conn: &Connection, call: &ToolCall) -> Result<(), TicketError> {
    conn.execute(
        "INSERT INTO tool_calls (id, workspace_id, ticket_id, agent_id, tool_name, state,
             idempotency_key, deadline_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            call.id,
            call.workspace_id,
            call.ticket_id,
            call.agent_id,
            call.tool_name,
            call.state,
            call.idempotency_key,
            call.deadline_at,
            call.created_at
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("idempotency_key already used".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

pub fn find_by_idempotency(
    conn: &Connection,
    ws: &str,
    key: &str,
) -> Result<Option<ToolCall>, TicketError> {
    conn.query_row(
        "SELECT id, workspace_id, ticket_id, agent_id, tool_name, state, idempotency_key,
                deadline_at, created_at, started_at, finished_at, error_code
         FROM tool_calls WHERE workspace_id = ?1 AND idempotency_key = ?2",
        params![ws, key],
        row_to_tool_call,
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

pub fn mark_tool_call(
    conn: &Connection,
    call_id: &str,
    state: &str,
    error_code: Option<&str>,
    now: i64,
) -> Result<(), TicketError> {
    conn.execute(
        "UPDATE tool_calls SET state = ?1, error_code = ?2,
             started_at = CASE WHEN ?1 = 'running' THEN ?3 ELSE started_at END,
             finished_at = CASE WHEN ?1 IN ('succeeded','failed','timed_out','cancelled','expired') THEN ?3 ELSE finished_at END
         WHERE id = ?4",
        params![state, error_code, now, call_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(())
}

fn row_to_tool_call(row: &rusqlite::Row) -> rusqlite::Result<ToolCall> {
    Ok(ToolCall {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        ticket_id: row.get(2)?,
        agent_id: row.get(3)?,
        tool_name: row.get(4)?,
        state: row.get(5)?,
        idempotency_key: row.get(6)?,
        deadline_at: row.get(7)?,
        created_at: row.get(8)?,
        started_at: row.get(9)?,
        finished_at: row.get(10)?,
        error_code: row.get(11)?,
    })
}

// ---------------------------------------------------------------- audit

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
    let id = new_id("a");
    conn.execute(
        "INSERT INTO audit_log (id, actor_type, actor_id, action, workspace_id, target_type, target_id, ip, metadata_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
        params![id, actor_type, actor_id, action, workspace_id, target_type, target_id, metadata_json, now],
    )
    .map(|_| ())
    // Append-only audit trail (T10): a write failure MUST NOT be swallowed —
    // the caller propagates it as part of the running operation.
    .map_err(|e| crate::db::map_sql_err(e, "audit_log"))
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};
    use mcp_studio_core::tickets::plan_propagation;
    use std::sync::Arc;
    use std::sync::Mutex;

    fn setup() -> (String, Arc<Mutex<Db>>, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-tk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        (
            dir.to_string_lossy().into_owned(),
            Arc::new(Mutex::new(db)),
            1_796_342_400_000,
        )
    }

    fn with_conn<F, T>(db: &Mutex<Db>, f: F) -> T
    where
        F: FnOnce(&Connection) -> T,
    {
        let guard = db.lock().unwrap();
        f(guard.conn())
    }

    #[test]
    fn atomic_claim_two_connections_one_winner() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T1", "", "[]", None, now)
        })
        .unwrap();

        // Two different connections to the same DB (two agents).
        let dir_path = std::path::PathBuf::from(&_dir);
        let db2 = Db::open(&dir_path.join("t.db")).unwrap();
        let g1 = db.lock().unwrap();
        let claimed1 =
            try_claim(g1.conn(), DEFAULT_WORKSPACE, &t.id, "agent-A", now, 30_000).unwrap();
        assert!(claimed1.is_some(), "first claim wins");
        drop(g1);
        let claimed2 = try_claim(
            db2.conn(),
            DEFAULT_WORKSPACE,
            &t.id,
            "agent-B",
            now + 1,
            30_000,
        )
        .unwrap();
        assert!(
            claimed2.is_none(),
            "double claim rejected (lost, not a false success)"
        );

        // final state: claimed by agent-A
        let final_t = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert_eq!(final_t.state, "claimed");
        assert_eq!(final_t.owner_agent.as_deref(), Some("agent-A"));
        std::fs::remove_dir_all(&dir_path).ok();
    }

    #[test]
    fn dependency_not_done_blocks_claim() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &b.id, &a.id)).unwrap();

        let claimed = with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &b.id, "agent-1", now, 30_000)
        });
        let err = claimed.unwrap_err();
        assert!(matches!(err, TicketError::ClaimBlocked { .. }));

        // after A is done → B can be claimed
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Review,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap();
        let claimed = with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &b.id, "agent-1", now + 1, 30_000)
        })
        .unwrap();
        assert!(claimed.is_some());
    }

    #[test]
    fn dependency_cycle_rejected() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &a.id, &b.id)).unwrap();
        let err =
            with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &b.id, &a.id)).unwrap_err();
        assert!(matches!(err, TicketError::Duplicate(m) if m.contains("cycle")));
    }

    #[test]
    fn invalid_transition_rejected_and_audited() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        // open → done directly: not valid
        let err = with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap_err();
        assert!(matches!(err, TicketError::InvalidTransition { .. }));
        // open → cancelled valid
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                TicketState::Cancelled,
                Actor::Agent,
                Some("x"),
                "no longer needed",
                now,
            )
        })
        .unwrap();
        let hist = with_conn(&db, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'ticket.transition' AND target_id = ?1",
                params![t.id],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
        assert_eq!(hist, 1);
    }

    #[test]
    fn contract_propagation_notice_and_unfinished() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // B references contract foo() from A
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"string"}"#,
                now,
            )
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // A moves to in_progress then changes contract foo → v2
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("planner"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("planner"),
                "",
                now,
            )
        })
        .unwrap();

        // Agent A becomes aware mid-work: plan changes → contract v2 / plan v3 (D23)
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now + 1,
            )
            .unwrap();
        });
        let plan_v = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &a.id)
                .unwrap()
                .unwrap()
                .plan_version
        });
        assert_eq!(plan_v, 3);

        // Propagation: A plan v3, B is being worked on (ref baseline = plan v2) → notice
        let actions = with_conn(&db, |c| {
            let refs = refs_to(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            let readers = readers_of(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            plan_propagation(&a.id, "foo", plan_v as u32, &refs, &readers)
        });
        assert_eq!(actions.len(), 1);
        with_conn(&db, |c| {
            apply_propagation(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                plan_v,
                &actions,
                now + 1,
            )
        })
        .unwrap();

        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, "plan_changed");

        // B re-reads A's plan → ack + baseline increases
        let acked = with_conn(&db, |c| {
            ack_by_reading(c, DEFAULT_WORKSPACE, &b.id, &a.id, now + 2)
        })
        .unwrap();
        assert_eq!(acked, 1);
        let remaining = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert!(remaining.is_empty());
    }

    #[test]
    fn referenced_done_ticket_becomes_unfinished() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // B finished (done) before A changed the contract
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Review,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap();

        // A changes contract foo → contract v2 / plan v3 (explicit propose, D23)
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now,
            )
        })
        .unwrap();
        let plan_v = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &a.id)
                .unwrap()
                .unwrap()
                .plan_version
        });
        let actions = with_conn(&db, |c| {
            let refs = refs_to(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            let readers = readers_of(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            plan_propagation(&a.id, "foo", plan_v as u32, &refs, &readers)
        });
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, PropagationAction::MarkUnfinished { .. }))
        );
        with_conn(&db, |c| {
            apply_propagation(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                plan_v,
                &actions,
                now + 1,
            )
        })
        .unwrap();

        let b_state = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &b.id).unwrap()).unwrap();
        assert_eq!(b_state.state, "unfinished");
    }

    #[test]
    fn contract_budget_exhausted_frozen_and_escalate() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        for i in 0..2 {
            with_conn(&db, |c| {
                check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
            })
            .expect("budget available");
            with_conn(&db, |c| {
                upsert_contract(
                    c,
                    DEFAULT_WORKSPACE,
                    &t.id,
                    &format!("fn{i}"),
                    "function",
                    "{}",
                    now + i,
                )
            })
            .unwrap();
        }

        // budget exhausted -> frozen
        let err = with_conn(&db, |c| {
            check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
        })
        .unwrap_err();
        assert!(matches!(err, TicketError::Frozen(m) if m.contains("ERR_CONTRACT_FROZEN")));
        let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert!(t2.plan_frozen);
    }

    #[test]
    fn commit_stale_check_rejects_stale_version() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // B commits with base A v1 — matches → not stale
        let stale = with_conn(&db, |c| {
            commit_stale_check(c, DEFAULT_WORKSPACE, &b.id, &[(a.id.clone(), 1)])
        })
        .unwrap();
        assert!(stale.is_empty());

        // A moves to v2; B still claims v1 → stale
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now + 1,
            )
        })
        .unwrap();
        let stale = with_conn(&db, |c| {
            commit_stale_check(c, DEFAULT_WORKSPACE, &b.id, &[(a.id.clone(), 1)])
        })
        .unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0]["current_version"], 2);
    }

    #[test]
    fn ping_pong_two_tickets_frozen() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // 4 alternating mutations within window (audit)
        for i in 0..4 {
            let (target, trigger) = if i % 2 == 0 {
                (&a.id, &b.id)
            } else {
                (&b.id, &a.id)
            };
            with_conn(&db, |c| {
                audit(
                    c,
                    "system",
                    None,
                    "ticket.contract_changed",
                    Some(DEFAULT_WORKSPACE),
                    Some("ticket"),
                    Some(target),
                    &serde_json::json!({ "triggered_by": trigger }).to_string(),
                    now + i,
                )
            })
            .unwrap();
        }
        let events = with_conn(&db, |c| {
            recent_contract_mutations(c, DEFAULT_WORKSPACE, 10_000, now + 4)
        })
        .unwrap();
        let pair = mcp_studio_core::tickets::detect_ping_pong(&events, 10_000, 3);
        let mut expect = [a.id.clone(), b.id.clone()];
        expect.sort();
        let mut got = pair.expect("ping-pong must be detected");
        got.0 = got.0.clone();
        let mut gotv = [got.0, got.1];
        gotv.sort();
        assert_eq!(gotv, expect);

        with_conn(&db, |c| {
            freeze_ping_pong(c, DEFAULT_WORKSPACE, &a.id, &b.id, now + 5)
        })
        .unwrap();
        let ta = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &a.id).unwrap()).unwrap();
        let tb = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &b.id).unwrap()).unwrap();
        assert!(ta.plan_frozen && tb.plan_frozen);
    }

    #[test]
    fn ping_pong_detected_from_production_commit_contract_change_path() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // 5 alternating mutations A,B,A,B,A through the production path (not fabricated audit).
        let order = [&a.id, &b.id, &a.id, &b.id, &a.id];
        for (i, tid) in order.iter().enumerate() {
            let write = ContractWrite {
                symbol: "s",
                kind: "function",
                signature_json: "{}",
                public_hash: "",
            };
            with_conn(&db, |c| {
                commit_contract_change(c, DEFAULT_WORKSPACE, tid, &write, now + i as i64)
            })
            .unwrap();
        }

        let events = with_conn(&db, |c| {
            recent_contract_mutations(c, DEFAULT_WORKSPACE, 10_000, now + 5)
        })
        .unwrap();
        assert!(
            events.iter().any(|e| e.triggered_by.is_some()),
            "triggered_by must be recorded from the production path: {events:?}"
        );
        let pair = mcp_studio_core::tickets::detect_ping_pong(&events, 10_000, 3);
        assert!(
            pair.is_some(),
            "ping-pong must be detected from the production path"
        );
    }

    #[test]
    fn janitor_releases_expired_claim() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &t.id, "agent-1", now, 100)
        })
        .unwrap();

        let (released, _deleted) = with_conn(&db, |c| janitor_run(c, now + 200)).unwrap();
        assert_eq!(released, 1);
        let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert_eq!(t2.state, "open");
        assert!(t2.owner_agent.is_none());
    }

    #[test]
    fn idempotency_key_unique() {
        let (_dir, db, now) = setup();
        let call = ToolCall {
            id: new_id("c"),
            workspace_id: DEFAULT_WORKSPACE.into(),
            ticket_id: None,
            agent_id: Some("agent-1".into()),
            tool_name: "ticket.list".into(),
            state: "queued".into(),
            idempotency_key: Some("key-1".into()),
            deadline_at: Some(now + 60_000),
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
        };
        with_conn(&db, |c| insert_tool_call(c, &call)).unwrap();
        let err = with_conn(&db, |c| insert_tool_call(c, &call)).unwrap_err();
        assert!(matches!(err, TicketError::Duplicate(_)));
        let found = with_conn(&db, |c| {
            find_by_idempotency(c, DEFAULT_WORKSPACE, "key-1").unwrap()
        })
        .unwrap();
        assert_eq!(found.id, call.id);
        with_conn(&db, |c| {
            mark_tool_call(c, &call.id, "running", None, now + 1)
        })
        .unwrap();
        with_conn(&db, |c| {
            mark_tool_call(c, &call.id, "succeeded", None, now + 2)
        })
        .unwrap();
        let done = with_conn(&db, |c| {
            find_by_idempotency(c, DEFAULT_WORKSPACE, "key-1").unwrap()
        })
        .unwrap();
        assert_eq!(done.state, "succeeded");
    }

    #[test]
    fn cross_workspace_rejected_fk() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        // create second workspace directly via SQL
        with_conn(&db, |c| {
            c.execute(
                "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
                 VALUES ('ws-x', 'x', 'X', '', 'm', '0', 'none', ?1, ?1)",
                params![now],
            )
        })
        .unwrap();
        // cross-workspace dependency is rejected by FK
        let err = with_conn(&db, |c| {
            c.execute(
                "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
                 VALUES ('ws-x', 't-other', ?1)",
                params![t.id],
            )
        })
        .unwrap_err();
        // composite FK requires the ticket in ws-x; fails → constraint
        assert!(matches!(err, rusqlite::Error::SqliteFailure(..)));
    }

    #[test]
    fn semantic_gate_public_hash_preserves_version_on_internal_refactor() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        let v1 = with_conn(&db, |c| {
            upsert_contract_hashed(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                &ContractWrite {
                    symbol: "add",
                    kind: "function",
                    signature_json: "{}",
                    public_hash: "HASH_A",
                },
                now,
            )
        })
        .unwrap();
        assert_eq!(v1.version, 1);
        assert_eq!(v1.public_hash, "HASH_A");

        // same hash → gate detects no change; different hash → changed.
        assert!(
            with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_A")
            })
            .unwrap()
        );
        assert!(
            !with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_B")
            })
            .unwrap()
        );

        let v2 = with_conn(&db, |c| {
            upsert_contract_hashed(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                &ContractWrite {
                    symbol: "add",
                    kind: "function",
                    signature_json: "{}",
                    public_hash: "HASH_B",
                },
                now + 1,
            )
        })
        .unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.public_hash, "HASH_B");

        // Upsert without a hash (plan without source) resets the gate → bump becomes possible again.
        let v3 = with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                "add",
                "function",
                "{}",
                now + 2,
            )
        })
        .unwrap();
        assert_eq!(v3.version, 3);
        assert_eq!(v3.public_hash, "");
        assert!(
            !with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_B")
            })
            .unwrap()
        );
    }

    #[test]
    fn upsert_contract_atomic_rollback_when_audit_fails() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        // Break `audit_log` so the audit write fails mid-transaction.
        with_conn(&db, |c| c.execute_batch("DROP TABLE audit_log;")).unwrap();

        let err = with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &t.id, "add", "function", "{}", now)
        })
        .unwrap_err();
        assert!(
            matches!(&err, TicketError::Db(_)),
            "must be a DB error: {err}"
        );

        // Rollback: contract not stored, version/mutations unchanged.
        assert!(
            with_conn(&db, |c| get_contract(c, DEFAULT_WORKSPACE, &t.id, "add"))
                .unwrap()
                .is_none()
        );
        let tk = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id))
            .unwrap()
            .unwrap();
        assert_eq!(tk.plan_version, 1, "plan_version did not increase");
        assert_eq!(tk.contract_mutations, 0, "mutation not recorded");
    }

    #[test]
    fn commit_contract_change_single_transaction_and_propagation() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // B references foo() owned by A.
        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        let write = ContractWrite {
            symbol: "foo",
            kind: "function",
            signature_json: r#"{"return":"i64"}"#,
            public_hash: "",
        };
        let (contract, notified) = with_conn(&db, |c| {
            commit_contract_change(c, DEFAULT_WORKSPACE, &a.id, &write, now + 1)
        })
        .unwrap();
        assert_eq!(contract.version, 2, "contract version increases");
        assert!(notified >= 1, "user B is notified");

        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, "plan_changed");
    }

    #[test]
    fn commit_contract_change_rollback_atomic_when_audit_fails() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();

        // Break audit_log so the audit write fails mid-combined-transaction.
        with_conn(&db, |c| c.execute_batch("DROP TABLE audit_log;")).unwrap();

        let write = ContractWrite {
            symbol: "foo",
            kind: "function",
            signature_json: "{}",
            public_hash: "",
        };
        let err = with_conn(&db, |c| {
            commit_contract_change(c, DEFAULT_WORKSPACE, &a.id, &write, now)
        })
        .unwrap_err();
        assert!(
            matches!(err, TicketError::Db(_)),
            "must be a DB error: {err}"
        );

        // Rollback: contract not stored, version/mutations unchanged.
        assert!(
            with_conn(&db, |c| get_contract(c, DEFAULT_WORKSPACE, &a.id, "foo"))
                .unwrap()
                .is_none()
        );
        let tk = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &a.id))
            .unwrap()
            .unwrap();
        assert_eq!(tk.plan_version, 1);
        assert_eq!(tk.contract_mutations, 0);
    }

    #[test]
    fn knowledge_refs_and_delete_ticket_with_audit() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket_with_refs(
                c,
                DEFAULT_WORKSPACE,
                "Auth Feature",
                "desc",
                r#"["crates/server/src/auth.rs"]"#,
                r#"[".knowledges/features/accounts-auth.md"]"#,
                None,
                now,
            )
        })
        .unwrap();
        assert_eq!(
            t.knowledge_refs_json,
            r#"[".knowledges/features/accounts-auth.md"]"#
        );

        let snap = with_conn(&db, |c| {
            delete_ticket_with_audit(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                "user",
                Some("admin"),
                "done and merged",
                now + 10,
            )
        })
        .unwrap();
        assert_eq!(snap.id, t.id);
        assert!(with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).is_none());
        let audit_count: i64 = with_conn(&db, |c| {
            Ok::<i64, TicketError>(
                c.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'ticket.delete' AND target_id = ?2",
                    params![DEFAULT_WORKSPACE, t.id],
                    |r| r.get(0),
                )
                .unwrap(),
            )
        })
        .unwrap();
        assert_eq!(audit_count, 1);
    }

    #[test]
    fn operator_note_piggyback_and_auto_ack() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        let (note, _nid) = with_conn(&db, |c| {
            add_ticket_note(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                "operator",
                NoteCategory::ScopeWrong,
                "Do not modify db.rs",
                now + 1,
            )
        })
        .unwrap();
        assert_eq!(note.category, "scope_wrong");

        let pending = with_conn(&db, |c| {
            pending_ticket_notes(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
        })
        .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].note, "Do not modify db.rs");

        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
        })
        .unwrap();
        assert!(notices.iter().any(|n| n.kind == "operator_note"));

        let acked = with_conn(&db, |c| {
            ack_ticket_notes(c, DEFAULT_WORKSPACE, &t.id, "agent-1", now + 2)
        })
        .unwrap();
        assert_eq!(acked, 1);
        assert!(
            with_conn(&db, |c| {
                pending_ticket_notes(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
            })
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn virtual_session_expired_to_pending_and_reference_cascade() {
        let (_dir, db, now) = setup();
        let parent = with_conn(&db, |c| {
            create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "Parent",
                "",
                r#"["src/lib.rs"]"#,
                None,
                now,
            )
        })
        .unwrap();
        let child_ref = with_conn(&db, |c| {
            create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "ChildRef",
                "",
                r#"["src/app.rs"]"#,
                None,
                now,
            )
        })
        .unwrap();
        let child_dep = with_conn(&db, |c| {
            create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "ChildDep",
                "",
                r#"["src/cli.rs"]"#,
                None,
                now,
            )
        })
        .unwrap();

        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &parent.id,
                "init",
                "function",
                "{}",
                now,
            )?;
            add_ref(
                c,
                DEFAULT_WORKSPACE,
                &child_ref.id,
                &parent.id,
                "init",
                "",
                now,
            )?;
            add_dependency(c, DEFAULT_WORKSPACE, &child_dep.id, &parent.id)?;
            try_claim(c, DEFAULT_WORKSPACE, &parent.id, "agent-1", now, 60_000)?;
            add_lock(c, DEFAULT_WORKSPACE, &parent.id, "src/lib.rs", "init")
        })
        .unwrap();

        // Janitor detects an expired virtual session (has active ticket_locks) -> pending + cascade.
        let (moved, _del) = with_conn(&db, |c| janitor_run(c, now + 70_000)).unwrap();
        assert_eq!(moved, 3);

        let p_after = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &parent.id).unwrap()
        })
        .unwrap();
        assert_eq!(p_after.state, "pending");
        assert_eq!(p_after.pending_reason, "expired");

        let cr_after = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &child_ref.id).unwrap()
        })
        .unwrap();
        assert_eq!(cr_after.state, "pending");
        assert_eq!(cr_after.pending_reason, "reference pending");

        let cd_after = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &child_dep.id).unwrap()
        })
        .unwrap();
        assert_eq!(cd_after.state, "pending");
        assert_eq!(cd_after.pending_reason, "reference pending");

        // Resume > 180_000 ms is rejected.
        assert!(
            with_conn(&db, |c| {
                resume_pending_ticket(
                    c,
                    DEFAULT_WORKSPACE,
                    &parent.id,
                    "agent-1",
                    MAX_VIRTUAL_SESSION_TTL_MS + 1,
                    now + 71_000,
                )
            })
            .is_err()
        );

        // Resume <= 180_000 ms restores the parent ticket & all descendants.
        let (resumed, restored) = with_conn(&db, |c| {
            resume_pending_ticket(
                c,
                DEFAULT_WORKSPACE,
                &parent.id,
                "agent-1",
                120_000,
                now + 72_000,
            )
        })
        .unwrap();
        assert_eq!(resumed.state, "claimed");
        assert_eq!(restored.len(), 2);
    }

    #[test]
    fn f11_eager_granular_locks_on_claim_and_cleanup() {
        let (_dir, db, now) = setup();
        let t_alpha = with_conn(&db, |c| {
            create_ticket_with_manifest(
                c,
                DEFAULT_WORKSPACE,
                "Update alpha",
                "",
                Some(TicketCategory::Feature),
                r#"[{"op":"update","path":"src/lib.rs","symbol":"alpha"}]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                now,
            )
        })
        .unwrap();
        let t_alpha_conflict = with_conn(&db, |c| {
            create_ticket_with_manifest(
                c,
                DEFAULT_WORKSPACE,
                "Also update alpha",
                "",
                Some(TicketCategory::Bugfix),
                r#"[{"op":"update","path":"src/lib.rs","symbol":"alpha"}]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                now,
            )
        })
        .unwrap();
        let t_beta_parallel = with_conn(&db, |c| {
            create_ticket_with_manifest(
                c,
                DEFAULT_WORKSPACE,
                "Update beta in parallel",
                "",
                Some(TicketCategory::Refactor),
                r#"[{"op":"update","path":"src/lib.rs","symbol":"beta"}]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                now,
            )
        })
        .unwrap();
        let t_whole_file = with_conn(&db, |c| {
            create_ticket_with_manifest(
                c,
                DEFAULT_WORKSPACE,
                "Whole file rewrite",
                "",
                Some(TicketCategory::Cleanup),
                r#"[{"op":"update","path":"src/lib.rs"}]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                now,
            )
        })
        .unwrap();

        // 1. Agent 1 claims t_alpha -> eagerly acquires lock `(src/lib.rs, alpha)`.
        let c1 = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &t_alpha.id,
                "agent-1",
                Some("sess-1"),
                now + 1,
                30_000,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(c1.ticket_type.as_deref(), Some("feature"));

        // 2. Agent 2 claiming t_alpha_conflict fails fast before opening any buffer!
        let err_same = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &t_alpha_conflict.id,
                "agent-2",
                Some("sess-2"),
                now + 2,
                30_000,
            )
        })
        .unwrap_err();
        assert!(matches!(err_same, TicketError::Duplicate(_)));
        let st_conflict = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &t_alpha_conflict.id).unwrap()
        })
        .unwrap();
        assert_eq!(
            st_conflict.state, "open",
            "failed claim must roll back cleanly"
        );

        // 3. Agent 3 claiming whole-file lock on src/lib.rs also fails fast while alpha is locked.
        let err_whole = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &t_whole_file.id,
                "agent-3",
                Some("sess-3"),
                now + 3,
                30_000,
            )
        })
        .unwrap_err();
        assert!(matches!(err_whole, TicketError::Duplicate(_)));

        // 4. Agent 2 claiming t_beta_parallel (different symbol on same file) succeeds!
        let c2 = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &t_beta_parallel.id,
                "agent-2",
                Some("sess-2"),
                now + 4,
                30_000,
            )
        })
        .unwrap();
        assert!(c2.is_some());

        // 5. Releasing t_alpha & t_beta_parallel frees all locks so t_whole_file can now be claimed.
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t_alpha.id,
                TicketState::Open,
                Actor::Agent,
                Some("agent-1"),
                "released",
                now + 5,
            )?;
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t_beta_parallel.id,
                TicketState::Open,
                Actor::Agent,
                Some("agent-2"),
                "released",
                now + 5,
            )
        })
        .unwrap();

        let c_whole = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &t_whole_file.id,
                "agent-3",
                Some("sess-3"),
                now + 6,
                30_000,
            )
        })
        .unwrap();
        assert!(c_whole.is_some());
    }

    #[test]
    fn f22_bug_request_quota_escalation_ownership_and_anti_self_lock() {
        let (_dir, db, now) = setup();
        let sess1 = "sess-worker-1";
        let sess2 = "sess-worker-2";

        // 1. Normal urgency requests are unlimited (> 6 allowed), stay `requested` past 60s.
        for i in 0..7 {
            let files = format!(r#"[{{"op":"update","path":"src/normal_{i}.rs"}}]"#);
            let req = with_conn(&db, |c| {
                create_ticket_request(
                    c,
                    DEFAULT_WORKSPACE,
                    &TicketRequestInput {
                        title: &format!("Normal bug {i}"),
                        description: "",
                        reason: "normal bug report",
                        evidence: "unit fail",
                        urgency: RequestUrgency::Normal,
                        creator_session_id: sess1,
                        blocked_ticket_id: None,
                        files_json: &files,
                        knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                    },
                    now,
                )
            })
            .unwrap();
            assert_eq!(req.state, "requested");
            assert_eq!(req.request_urgency, "normal");
            assert_eq!(req.emergency_at, None);
        }

        // 2. Deduplication rejects another active bugfix touching the same (path, symbol)
        let dup_err = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Dup bug",
                    description: "",
                    reason: "duplicate target",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess2,
                    blocked_ticket_id: None,
                    files_json: r#"[{"op":"update","path":"src/normal_0.rs"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 1,
            )
        })
        .unwrap_err();
        assert!(matches!(dup_err, TicketError::DuplicateActiveBugfix { .. }));

        // 3. Emergency urgency is capped at MAX_ACTIVE_EMERGENCY_PER_SESSION = 5 per session
        let mut emg_ids = Vec::new();
        for i in 0..5 {
            let files = format!(r#"[{{"op":"update","path":"src/emg_{i}.rs","symbol":"fn_{i}"}}]"#);
            let req = with_conn(&db, |c| {
                create_ticket_request(
                    c,
                    DEFAULT_WORKSPACE,
                    &TicketRequestInput {
                        title: &format!("Emergency bug {i}"),
                        description: "",
                        reason: "critical panic",
                        evidence: "stacktrace",
                        urgency: RequestUrgency::Emergency,
                        creator_session_id: sess1,
                        blocked_ticket_id: None,
                        files_json: &files,
                        knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                    },
                    now,
                )
            })
            .unwrap();
            assert_eq!(req.emergency_at, Some(now + EMERGENCY_REVIEW_WINDOW_MS));
            emg_ids.push(req.id);
        }
        // 6th emergency request for sess1 fails with EmergencyQuotaExceeded
        let quota_err = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Emergency 6",
                    description: "",
                    reason: "too many",
                    evidence: "",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: sess1,
                    blocked_ticket_id: None,
                    files_json: r#"[{"op":"update","path":"src/emg_5.rs"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 2,
            )
        })
        .unwrap_err();
        assert!(matches!(
            quota_err,
            TicketError::EmergencyQuotaExceeded { active: 5, max: 5 }
        ));

        // Different session (sess2) still has its own 5-ticket emergency quota
        let s2_emg = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Sess2 Emergency",
                    description: "",
                    reason: "isolated quota",
                    evidence: "",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: sess2,
                    blocked_ticket_id: None,
                    files_json: r#"[{"op":"update","path":"src/emg_0.rs","symbol":"other_sym"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 3,
            )
        })
        .unwrap();
        assert_eq!(s2_emg.state, "requested");

        // 4. Requested ticket cannot be claimed before review / escalation
        let pending_err = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &emg_ids[0],
                "agent-1",
                Some(sess1),
                now + 10,
                30_000,
            )
        })
        .unwrap_err();
        assert!(matches!(
            pending_err,
            TicketError::RequestReviewPending { .. }
        ));

        // 5. Before 60s, janitor does NOT escalate emergency requests
        let (rel_early, _, esc_early) = with_conn(&db, |c| {
            janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS - 1)
        })
        .unwrap();
        assert_eq!(rel_early, 0);
        assert!(esc_early.is_empty());

        // At 60s, the 5 `now`-created emergency requests escalate while `now+3` waits 3ms more;
        // at 60s+3ms, the 6th emergency request escalates too while normal requests stay `requested`.
        let (_, _, esc_due) = with_conn(&db, |c| {
            janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS)
        })
        .unwrap();
        assert_eq!(esc_due.len(), 5);
        let (_, _, esc_due_2) = with_conn(&db, |c| {
            janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS + 3)
        })
        .unwrap();
        assert_eq!(esc_due_2.len(), 1);
        assert_eq!(esc_due_2[0].1, s2_emg.id);
        let escalated_t = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &emg_ids[0]).unwrap()
        })
        .unwrap();
        assert_eq!(escalated_t.state, "emergency");

        // 6. Another worker (sess2) is blocked from claiming sess1's emergency ticket
        let locked_err = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &emg_ids[0],
                "agent-2",
                Some(sess2),
                now + 70_000,
                30_000,
            )
        })
        .unwrap_err();
        assert!(matches!(locked_err, TicketError::CreatorOwnershipLocked(_)));

        // Releasing ownership lets sess2 claim it
        let released_own = with_conn(&db, |c| {
            release_ticket_ownership(
                c,
                DEFAULT_WORKSPACE,
                &emg_ids[0],
                "handoff to sess2",
                "user",
                Some("lead"),
                now + 71_000,
            )
        })
        .unwrap();
        assert_eq!(released_own.state, "open");
        assert!(released_own.created_by_session_id.is_none());
        let claimed_by_s2 = with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &emg_ids[0],
                "agent-2",
                Some(sess2),
                now + 72_000,
                30_000,
            )
        })
        .unwrap();
        assert!(claimed_by_s2.is_some());

        // 7. Anti-self-locking (`blocked_ticket_id`): claiming bugfix pauses blocked ticket and resumes it on `Done`
        let feature_t = with_conn(&db, |c| {
            create_ticket_with_manifest(
                c,
                DEFAULT_WORKSPACE,
                "Feature work",
                "",
                Some(TicketCategory::Feature),
                r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                now + 73_000,
            )
        })
        .unwrap();
        with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &feature_t.id,
                "agent-1",
                Some(sess1),
                now + 74_000,
                30_000,
            )
        })
        .unwrap()
        .unwrap();

        let blocking_bug = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Bug blocking feature",
                    description: "",
                    reason: "shared_fn has bug",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess1,
                    blocked_ticket_id: Some(&feature_t.id),
                    files_json: r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 75_000,
            )
        })
        .unwrap();
        with_conn(&db, |c| {
            approve_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &blocking_bug.id,
                false,
                None,
                None,
                "user",
                Some("lead"),
                now + 76_000,
            )
        })
        .unwrap();

        // Claiming blocking_bug automatically pauses feature_t (`blocked`) & moves its lock
        with_conn(&db, |c| {
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &blocking_bug.id,
                "agent-1",
                Some(sess1),
                now + 77_000,
                30_000,
            )
        })
        .unwrap()
        .unwrap();
        let paused_feature = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
        })
        .unwrap();
        assert_eq!(paused_feature.state, "blocked");
        assert_eq!(
            paused_feature.pending_reason,
            format!("paused for bugfix {}", blocking_bug.id)
        );

        // Complete blocking_bug -> feature_t automatically resumes to `claimed` with lock restored
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &blocking_bug.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("agent-1"),
                "fixing",
                now + 78_000,
            )?;
            transition(
                c,
                DEFAULT_WORKSPACE,
                &blocking_bug.id,
                TicketState::Review,
                Actor::Agent,
                Some("agent-1"),
                "ready",
                now + 79_000,
            )?;
            transition(
                c,
                DEFAULT_WORKSPACE,
                &blocking_bug.id,
                TicketState::Done,
                Actor::Agent,
                Some("agent-1"),
                "done",
                now + 80_000,
            )
        })
        .unwrap();
        let resumed_feature = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
        })
        .unwrap();
        assert_eq!(resumed_feature.state, "claimed");
        assert!(resumed_feature.pending_reason.is_empty());

        // 8. Reject request cancels it and emits `ticket_request_rejected` notice
        let to_reject = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Reject me",
                    description: "",
                    reason: "not needed",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess2,
                    blocked_ticket_id: None,
                    files_json: r#"[{"op":"update","path":"src/rej.rs"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 81_000,
            )
        })
        .unwrap();
        let rejected = with_conn(&db, |c| {
            reject_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &to_reject.id,
                "out of scope",
                "user",
                Some("lead"),
                now + 82_000,
            )
        })
        .unwrap();
        assert_eq!(rejected.state, "cancelled");
        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&to_reject.id)).unwrap()
        });
        assert!(
            notices
                .iter()
                .any(|n| n.kind == "ticket_request_rejected" && n.message.contains("out of scope"))
        );

        // 9. release_ticket_ownership rejects terminal `done`/`cancelled` tickets
        let rel_term_err = with_conn(&db, |c| {
            release_ticket_ownership(
                c,
                DEFAULT_WORKSPACE,
                &to_reject.id,
                "cannot reopen cancelled",
                "user",
                Some("lead"),
                now + 83_000,
            )
        })
        .unwrap_err();
        assert!(matches!(
            rel_term_err,
            TicketError::InvalidTransition { .. }
        ));

        // 10. Deleting a claimed bugfix ticket unpauses its `blocked_ticket_id`
        let bug_del = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Delete me while blocking feature",
                    description: "",
                    reason: "duplicate of upstream",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess1,
                    blocked_ticket_id: Some(&feature_t.id),
                    files_json: r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 84_000,
            )
        })
        .unwrap();
        with_conn(&db, |c| {
            approve_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &bug_del.id,
                false,
                None,
                None,
                "user",
                Some("lead"),
                now + 85_000,
            )?;
            try_claim_with_session(
                c,
                DEFAULT_WORKSPACE,
                &bug_del.id,
                "agent-1",
                Some(sess1),
                now + 86_000,
                30_000,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id)
                .unwrap())
            .unwrap()
            .state,
            "blocked"
        );
        with_conn(&db, |c| {
            delete_ticket_with_audit(
                c,
                DEFAULT_WORKSPACE,
                &bug_del.id,
                "user",
                Some("lead"),
                "superseded",
                now + 87_000,
            )
        })
        .unwrap();
        let resumed_after_del = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
        })
        .unwrap();
        assert_eq!(resumed_after_del.state, "claimed");
        assert!(resumed_after_del.pending_reason.is_empty());
    }
}
