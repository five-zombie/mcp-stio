//! Persistent MCP agent session tracking (Phase 9 / D29 / T-9.9):
//! - `Mcp-Session-Id` header sessions: idle TTL 20 minutes (`HEADER_SESSION_IDLE_MS`)
//! - Body `session-id` UUID sessions: idle TTL 1 hour (`BODY_UUID_SESSION_IDLE_MS`),
//!   winning over `Mcp-Session-Id` when both are present.
//! - Human-friendly session `alias` (e.g. "Planner") set via MCP `session.alias` or Dashboard rename.
//! - Idle expiration automatically removes expired sessions and reopens any active tickets
//!   still bound to them (releasing `ticket_locks` and recording `audit_log`).

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{DbError, map_sql_err};
use crate::tickets::{TicketError, audit, commit_or_rollback, release_ticket_locks};

/// Idle timeout for `Mcp-Session-Id` HTTP header sessions (20 minutes).
pub const HEADER_SESSION_IDLE_MS: i64 = 20 * 60 * 1000;

/// Idle timeout for explicit UUID `session-id` in the request body (1 hour).
pub const BODY_UUID_SESSION_IDLE_MS: i64 = 60 * 60 * 1000;

/// Lifetime for OAuth `Single session` grants (24 hours, D45 / T-28.2).
pub const SINGLE_SESSION_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// Refresh cadence for OAuth `Single session` grants while active (5 hours, D45 / T-28.2).
pub const SINGLE_SESSION_REFRESH_INTERVAL_MS: i64 = 5 * 60 * 60 * 1000;

/// Maximum length for a human-friendly session alias (e.g. "Planner").
pub const MAX_SESSION_ALIAS_LEN: usize = 48;

pub const SOURCE_MCP_HEADER: &str = "mcp_header";
pub const SOURCE_BODY_UUID: &str = "body_uuid";

#[derive(Debug, Clone)]
pub struct McpSessionRecord {
    pub workspace_id: String,
    pub session_key: String,
    pub session_source: String,
    pub alias: String,
    pub agent_id: Option<String>,
    pub protocol_version: String,
    pub idle_ttl_ms: i64,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
    pub knowledge_write_delegated: bool,
    pub ticket_create_delegated: bool,
    pub lsp_exec_delegated: bool,
    pub active_tickets: u32,
}

fn db_err(e: rusqlite::Error) -> DbError {
    map_sql_err(e, "mcp_sessions")
}

/// Generate a random RFC 4122 version-4 UUID string (`8-4-4-4-12` lowercase hex).
pub fn new_uuid() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15],
    )
}

/// Validate canonical 36-character UUID format (`8-4-4-4-12` hex digits).
pub fn is_valid_uuid(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validate and normalize a session alias (empty clears alias; 1..=48 safe characters).
pub fn normalize_alias(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().count() > MAX_SESSION_ALIAS_LEN {
        return Err(format!(
            "session alias must be at most {MAX_SESSION_ALIAS_LEN} characters"
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
    {
        return Err("session alias contains disallowed control or markup characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Workspace-scoped SHA-256 hash so identical UUIDs in different workspaces remain isolated (D21).
pub fn hash_session_id(workspace_id: &str, session_key: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(workspace_id.as_bytes());
    h.update(b":");
    h.update(session_key.as_bytes());
    h.finalize().to_vec()
}

/// Insert or refresh an MCP session row without reloading delegations or active ticket counts (`T-PERF.1.3`).
#[allow(clippy::too_many_arguments)] // maps 1:1 to mcp_sessions columns
pub fn touch_or_upsert_session_light(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    session_source: &str,
    agent_id: Option<&str>,
    protocol_version: &str,
    idle_ttl_ms: i64,
    now: i64,
) -> Result<(), DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    let expires_at = now.saturating_add(idle_ttl_ms.max(1));
    conn.execute(
        "INSERT INTO mcp_sessions (
             id_hash, workspace_id, session_key, session_source, alias,
             agent_id, protocol_version, idle_ttl_ms, created_at, last_seen, expires_at
         ) VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?7, ?8, ?8, ?9)
         ON CONFLICT(id_hash) DO UPDATE SET
             session_key = excluded.session_key,
             session_source = excluded.session_source,
             agent_id = COALESCE(excluded.agent_id, mcp_sessions.agent_id),
             protocol_version = excluded.protocol_version,
             idle_ttl_ms = excluded.idle_ttl_ms,
             last_seen = excluded.last_seen,
             expires_at = excluded.expires_at",
        params![
            id_hash,
            workspace_id,
            session_key,
            session_source,
            agent_id,
            protocol_version,
            idle_ttl_ms,
            now,
            expires_at,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Record or refresh an MCP session in `mcp_sessions`, preserving any existing `alias`.
#[allow(clippy::too_many_arguments)] // maps 1:1 to mcp_sessions columns
pub fn upsert_session(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    session_source: &str,
    agent_id: Option<&str>,
    protocol_version: &str,
    idle_ttl_ms: i64,
    now: i64,
) -> Result<McpSessionRecord, DbError> {
    touch_or_upsert_session_light(
        conn,
        workspace_id,
        session_key,
        session_source,
        agent_id,
        protocol_version,
        idle_ttl_ms,
        now,
    )?;

    get_session(conn, workspace_id, session_key)?
        .ok_or_else(|| DbError::Sql("failed to reload upserted mcp_session".to_string()))
}

/// Touch an existing non-expired session (`expires_at > now`) and extend its idle deadline.
/// Returns `Ok(None)` if missing or already expired.
pub fn touch_session(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    let existing: Option<(i64, i64)> = conn
        .query_row(
            "SELECT idle_ttl_ms, expires_at FROM mcp_sessions
             WHERE id_hash = ?1 AND workspace_id = ?2",
            params![id_hash, workspace_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err)?;

    let Some((idle_ttl_ms, expires_at)) = existing else {
        return Ok(None);
    };
    if expires_at <= now {
        return Ok(None);
    }

    let next_exp = now.saturating_add(idle_ttl_ms.max(1));
    conn.execute(
        "UPDATE mcp_sessions SET last_seen = ?1, expires_at = ?2
         WHERE id_hash = ?3 AND workspace_id = ?4",
        params![now, next_exp, id_hash, workspace_id],
    )
    .map_err(db_err)?;

    get_session(conn, workspace_id, session_key)
}

/// Fetch a single session record by `(workspace_id, session_key)`.
pub fn get_session(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
) -> Result<Option<McpSessionRecord>, DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    conn.query_row(
        "SELECT s.workspace_id, s.session_key, s.session_source, s.alias,
                s.agent_id, s.protocol_version, s.idle_ttl_ms,
                s.created_at, s.last_seen, s.expires_at,
                EXISTS (
                    SELECT 1 FROM mcp_session_delegations d
                    WHERE d.workspace_id = s.workspace_id
                      AND d.session_id_hash = s.id_hash
                      AND d.capability = 'knowledge_write'
                ) AS knowledge_write_delegated,
                EXISTS (
                    SELECT 1 FROM mcp_session_delegations d
                    WHERE d.workspace_id = s.workspace_id
                      AND d.session_id_hash = s.id_hash
                      AND d.capability = 'ticket_create'
                ) AS ticket_create_delegated,
                EXISTS (
                    SELECT 1 FROM mcp_session_delegations d
                    WHERE d.workspace_id = s.workspace_id
                      AND d.session_id_hash = s.id_hash
                      AND d.capability = 'lsp_exec'
                ) AS lsp_exec_delegated,
                (SELECT COUNT(*) FROM tickets t
                 WHERE t.workspace_id = s.workspace_id
                   AND t.mcp_session_id = s.session_key
                   AND t.state IN ('claimed','in_progress','pending','unfinished')) AS active_tickets
         FROM mcp_sessions s
         WHERE s.id_hash = ?1 AND s.workspace_id = ?2",
        params![id_hash, workspace_id],
        row_to_session,
    )
    .optional()
    .map_err(db_err)
}

/// Update the friendly `alias` for an active session and record an audit log entry.
pub fn set_alias(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    alias: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    let updated = conn
        .execute(
            "UPDATE mcp_sessions SET alias = ?1
             WHERE id_hash = ?2 AND workspace_id = ?3 AND expires_at > ?4",
            params![alias, id_hash, workspace_id, now],
        )
        .map_err(db_err)?;
    if updated == 0 {
        return Ok(None);
    }
    // Best-effort audit; surface DB error if audit insert fails.
    audit(
        conn,
        actor_type,
        actor_id,
        "session.alias",
        Some(workspace_id),
        Some("mcp_session"),
        Some(session_key),
        &serde_json::json!({
            "session_key": session_key,
            "alias": alias,
        })
        .to_string(),
        now,
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;

    get_session(conn, workspace_id, session_key)
}

/// List all non-expired sessions in a workspace ordered by most recently active.
pub fn list_active_sessions(
    conn: &Connection,
    workspace_id: &str,
    now: i64,
) -> Result<Vec<McpSessionRecord>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT s.workspace_id, s.session_key, s.session_source, s.alias,
                    s.agent_id, s.protocol_version, s.idle_ttl_ms,
                    s.created_at, s.last_seen, s.expires_at,
                    EXISTS (
                        SELECT 1 FROM mcp_session_delegations d
                        WHERE d.workspace_id = s.workspace_id
                          AND d.session_id_hash = s.id_hash
                          AND d.capability = 'knowledge_write'
                    ) AS knowledge_write_delegated,
                    EXISTS (
                        SELECT 1 FROM mcp_session_delegations d
                        WHERE d.workspace_id = s.workspace_id
                          AND d.session_id_hash = s.id_hash
                          AND d.capability = 'ticket_create'
                    ) AS ticket_create_delegated,
                    EXISTS (
                        SELECT 1 FROM mcp_session_delegations d
                        WHERE d.workspace_id = s.workspace_id
                          AND d.session_id_hash = s.id_hash
                          AND d.capability = 'lsp_exec'
                    ) AS lsp_exec_delegated,
                    (SELECT COUNT(*) FROM tickets t
                     WHERE t.workspace_id = s.workspace_id
                       AND t.mcp_session_id = s.session_key
                       AND t.state IN ('claimed','in_progress','pending','unfinished')) AS active_tickets
             FROM mcp_sessions s
             WHERE s.workspace_id = ?1 AND s.expires_at > ?2
             ORDER BY s.last_seen DESC LIMIT 200",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![workspace_id, now], row_to_session)
        .map_err(db_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
}

#[allow(clippy::too_many_arguments)] // internal delegation helper mapping 1:1 to SQL & audit parameters
fn set_capability_delegation(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    capability: &str,
    audit_action: &str,
    delegated: bool,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    let active: Option<i64> = conn
        .query_row(
            "SELECT expires_at FROM mcp_sessions
             WHERE id_hash = ?1 AND workspace_id = ?2 AND expires_at > ?3",
            params![id_hash, workspace_id, now],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    if active.is_none() {
        return Ok(None);
    }
    if delegated {
        conn.execute(
            "INSERT OR REPLACE INTO mcp_session_delegations (
                workspace_id, session_id_hash, capability, granted_by, granted_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![workspace_id, id_hash, capability, actor_id, now],
        )
        .map_err(db_err)?;
    } else {
        conn.execute(
            "DELETE FROM mcp_session_delegations
             WHERE workspace_id = ?1 AND session_id_hash = ?2 AND capability = ?3",
            params![workspace_id, id_hash, capability],
        )
        .map_err(db_err)?;
    }
    audit(
        conn,
        actor_type,
        actor_id,
        audit_action,
        Some(workspace_id),
        Some("mcp_session"),
        Some(session_key),
        &serde_json::json!({
            "session_key": session_key,
            "delegated": delegated,
        })
        .to_string(),
        now,
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;

    get_session(conn, workspace_id, session_key)
}

fn has_capability_delegation(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    capability: &str,
    now: i64,
) -> Result<bool, DbError> {
    let id_hash = hash_session_id(workspace_id, session_key);
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1
               FROM mcp_sessions s
               JOIN mcp_session_delegations d
                 ON d.workspace_id = s.workspace_id
                AND d.session_id_hash = s.id_hash
              WHERE s.id_hash = ?1
                AND s.workspace_id = ?2
                AND s.expires_at > ?3
                AND d.capability = ?4",
            params![id_hash, workspace_id, now, capability],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    Ok(exists.is_some())
}

/// Grant or revoke per-session `knowledge.write` delegation for an active session and write an audit entry.
pub fn set_knowledge_write_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    delegated: bool,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    set_capability_delegation(
        conn,
        workspace_id,
        session_key,
        "knowledge_write",
        "session.knowledge_write_delegate",
        delegated,
        actor_type,
        actor_id,
        now,
    )
}

/// Check whether `(workspace_id, session_key)` is an active session with `knowledge.write` delegation.
pub fn has_knowledge_write_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now: i64,
) -> Result<bool, DbError> {
    has_capability_delegation(conn, workspace_id, session_key, "knowledge_write", now)
}

/// Grant or revoke per-session ticket lifecycle delegation (`ticket.create`, `ticket.delete`,
/// `ticket.freeze`, `plan.create`, `plan.update`, `plan.promote`) for an active session and write an audit entry.
pub fn set_ticket_create_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    delegated: bool,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    set_capability_delegation(
        conn,
        workspace_id,
        session_key,
        "ticket_create",
        "session.ticket_create_delegate",
        delegated,
        actor_type,
        actor_id,
        now,
    )
}

/// Check whether `(workspace_id, session_key)` is an active session with ticket lifecycle delegation.
pub fn has_ticket_create_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now: i64,
) -> Result<bool, DbError> {
    has_capability_delegation(conn, workspace_id, session_key, "ticket_create", now)
}

/// Grant or revoke per-session LSP execution delegation (`LspSidecarSource` / `LspClientSession`)
/// for an active session and write an audit entry.
pub fn set_lsp_exec_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    delegated: bool,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Option<McpSessionRecord>, DbError> {
    set_capability_delegation(
        conn,
        workspace_id,
        session_key,
        "lsp_exec",
        "session.lsp_exec_delegate",
        delegated,
        actor_type,
        actor_id,
        now,
    )
}

/// Check whether `(workspace_id, session_key)` is an active session with `lsp_exec` delegation.
pub fn has_lsp_exec_delegate(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now: i64,
) -> Result<bool, DbError> {
    has_capability_delegation(conn, workspace_id, session_key, "lsp_exec", now)
}

/// Count non-expired sessions grouped by `workspace_id` (used in workspace list & detail views).
pub fn count_active_sessions_by_workspace(
    conn: &Connection,
    now: i64,
) -> Result<HashMap<String, u32>, DbError> {
    let mut map = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT workspace_id, COUNT(*) FROM mcp_sessions
             WHERE expires_at > ?1
             GROUP BY workspace_id",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(db_err)?;
    for row in rows {
        let (ws_id, count_i64) = row.map_err(db_err)?;
        let count = u32::try_from(count_i64).map_err(|_| {
            DbError::Sql(format!(
                "active session count out of u32 range for workspace '{ws_id}': {count_i64}"
            ))
        })?;
        map.insert(ws_id, count);
    }
    Ok(map)
}

/// Map `session_key -> non-empty alias` for a workspace (used to enrich ticket responses).
pub fn alias_map(
    conn: &Connection,
    workspace_id: &str,
) -> Result<HashMap<String, String>, DbError> {
    let mut map = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT session_key, alias FROM mcp_sessions
             WHERE workspace_id = ?1 AND session_key != '' AND alias != ''",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(db_err)?;
    for row in rows {
        let (k, v) = row.map_err(db_err)?;
        map.insert(k, v);
    }
    Ok(map)
}

/// Expire all idle sessions (`expires_at <= now`):
/// - Reopens any active tickets (`claimed`/`in_progress`/`pending`) still bound to the expired
///   session back to `open` (clearing `owner_agent`, `mcp_session_id`, `claim_expires_at`,
///   `pending_reason`), releases `ticket_locks`, and writes `audit_log`.
/// - Deletes the expired rows from `mcp_sessions`.
///
/// Returns `(expired_session_count, reopened_tickets: Vec<(workspace_id, ticket_id)>)`.
pub fn expire_idle_sessions(
    conn: &Connection,
    now: i64,
) -> Result<(u32, Vec<(String, String)>), TicketError> {
    // Skip acquiring a SQLite write lock when nothing in any expiry table is due (T-PERF.1.1).
    let has_expired: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM mcp_sessions WHERE expires_at <= ?1)
                 OR EXISTS(SELECT 1 FROM oauth_single_session_grants WHERE expires_at <= ?1)
                 OR EXISTS(
                     SELECT 1 FROM oauth_remembered_consents
                      WHERE session_expires_at IS NOT NULL AND session_expires_at <= ?1
                 )",
            params![now],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| TicketError::Db(db_err(e)))?
        != 0;
    if !has_expired {
        return Ok((0, Vec::new()));
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| TicketError::Db(db_err(e)))?;
    let result = (|| {
        let mut expired_rows: Vec<(Vec<u8>, String, String, String)> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT id_hash, workspace_id, session_key, session_source
                     FROM mcp_sessions
                     WHERE expires_at <= ?1",
                )
                .map_err(|e| TicketError::Db(db_err(e)))?;
            let rows = stmt
                .query_map(params![now], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(|e| TicketError::Db(db_err(e)))?;
            for r in rows {
                expired_rows.push(r.map_err(|e| TicketError::Db(db_err(e)))?);
            }
        }

        let mut reopened: Vec<(String, String)> = Vec::new();
        let expired_count = expired_rows.len() as u32;

        for (id_hash, ws_id, session_key, source) in expired_rows {
            if !session_key.is_empty() {
                let mut tids: Vec<(String, String)> = Vec::new();
                {
                    // F44 / T-44.4: keep tickets frozen awaiting human commit parity review intact
                    // so idle session timeouts never reopen them or discard staged virtual buffers.
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, state FROM tickets
                             WHERE workspace_id = ?1 AND mcp_session_id = ?2
                               AND state IN ('claimed','in_progress','pending','blocked','unfinished','review')
                               AND NOT (state = 'pending' AND pending_reason = ?3)",
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    let rows = stmt
                        .query_map(
                            params![
                                &ws_id,
                                &session_key,
                                mcp_studio_core::tickets::PENDING_REASON_PARITY_REVIEW
                            ],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    for r in rows {
                        tids.push(r.map_err(|e| TicketError::Db(db_err(e)))?);
                    }
                }

                for (tid, st) in tids {
                    if st == "review" {
                        conn.execute(
                            "UPDATE tickets
                             SET owner_agent = NULL, mcp_session_id = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, &ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    } else {
                        release_ticket_locks(conn, &ws_id, &tid)?;
                        conn.execute(
                            "UPDATE tickets
                             SET state = 'open', pending_reason = '', owner_agent = NULL,
                                 mcp_session_id = NULL, claim_expires_at = NULL,
                                 claim_hold_at = NULL, claim_extended_count = 0,
                                 claim_paused_at = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, &ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                        reopened.push((ws_id.clone(), tid.clone()));
                    }
                    conn.execute(
                        "UPDATE tickets
                         SET priority_session_id = NULL, updated_at = ?1
                         WHERE workspace_id = ?2 AND priority_session_id = ?3",
                        params![now, &ws_id, &session_key],
                    )
                    .map_err(|e| TicketError::Db(db_err(e)))?;
                    audit(
                        conn,
                        "system",
                        None,
                        "session.idle_expired",
                        Some(&ws_id),
                        Some("ticket"),
                        Some(&tid),
                        &serde_json::json!({
                            "mcp_session_id": session_key,
                            "session_source": source,
                            "previous_state": st,
                            "reason": "session_idle_timeout",
                        })
                        .to_string(),
                        now,
                    )?;
                }

                // D40: if the expired session was the `created_by_session_id` on any requested/emergency/
                // open/blocked/unfinished/review ticket, clear ownership so no ticket deadlocks permanently.
                let mut creator_tids: Vec<(String, String)> = Vec::new();
                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, state FROM tickets
                             WHERE workspace_id = ?1 AND created_by_session_id = ?2
                               AND state IN ('requested','emergency','open','blocked','unfinished','review')",
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    let rows = stmt
                        .query_map(params![&ws_id, &session_key], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    for r in rows {
                        creator_tids.push(r.map_err(|e| TicketError::Db(db_err(e)))?);
                    }
                }
                for (tid, st) in creator_tids {
                    if matches!(st.as_str(), "blocked" | "unfinished" | "review") {
                        conn.execute(
                            "UPDATE tickets
                             SET created_by_session_id = NULL, emergency_at = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, &ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    } else {
                        release_ticket_locks(conn, &ws_id, &tid)?;
                        conn.execute(
                            "UPDATE tickets
                             SET state = 'open', created_by_session_id = NULL, emergency_at = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, &ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                        conn.execute(
                            "UPDATE ticket_notices SET state = 'acked'
                             WHERE workspace_id = ?1 AND ticket_id = ?2
                               AND kind IN ('ticket_requested','ticket_emergency') AND state = 'pending'",
                            params![&ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                        if !reopened.iter().any(|(w, id)| w == &ws_id && id == &tid) {
                            reopened.push((ws_id.clone(), tid.clone()));
                        }
                    }
                    audit(
                        conn,
                        "system",
                        None,
                        "session.idle_expired_creator_released",
                        Some(&ws_id),
                        Some("ticket"),
                        Some(&tid),
                        &serde_json::json!({
                            "created_by_session_id": session_key,
                            "session_source": source,
                            "previous_state": st,
                            "reason": "creator_session_idle_timeout",
                        })
                        .to_string(),
                        now,
                    )?;
                }
            }

            conn.execute(
                "DELETE FROM mcp_sessions WHERE id_hash = ?1",
                params![id_hash],
            )
            .map_err(|e| TicketError::Db(db_err(e)))?;
            if !session_key.is_empty() {
                conn.execute(
                    "DELETE FROM oauth_single_session_grants
                      WHERE target_kind = 'workspace' AND target_id = ?1 AND session_key = ?2",
                    params![&ws_id, &session_key],
                )
                .map_err(|e| TicketError::Db(db_err(e)))?;
                conn.execute(
                    "UPDATE oauth_remembered_consents
                        SET pinned_session_id = NULL,
                            session_refreshed_at = NULL,
                            session_expires_at = NULL
                      WHERE target_kind = 'workspace'
                        AND target_id = ?1
                        AND pinned_session_id = ?2",
                    params![&ws_id, &session_key],
                )
                .map_err(|e| TicketError::Db(db_err(e)))?;
            }
        }

        // Clean up any expired single-session grants (workspace or proxy) and stale remembered pins.
        conn.execute(
            "DELETE FROM oauth_single_session_grants WHERE expires_at <= ?1",
            params![now],
        )
        .map_err(|e| TicketError::Db(db_err(e)))?;
        conn.execute(
            "UPDATE oauth_remembered_consents
                SET pinned_session_id = NULL,
                    session_refreshed_at = NULL,
                    session_expires_at = NULL
              WHERE session_expires_at IS NOT NULL AND session_expires_at <= ?1",
            params![now],
        )
        .map_err(|e| TicketError::Db(db_err(e)))?;

        Ok((expired_count, reopened))
    })();
    commit_or_rollback(conn, result)
}

// ---------------------------------------------------------------- OAuth Single-Session Lifecycle (T-28.2, D45)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleSessionGrant {
    pub target_kind: String,
    pub target_id: String,
    pub grant_subject: String,
    pub client_id: String,
    pub session_key: String,
    pub created_at: i64,
    pub last_refreshed_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleSessionResolution {
    pub session_key: String,
    pub created_at: i64,
    pub last_refreshed_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
    pub newly_issued: bool,
    pub rolled_over: bool,
    pub previous_session_key: Option<String>,
    pub refreshed: bool,
    pub reopened_tickets: Vec<(String, String)>,
}

fn row_to_single_session_grant(r: &rusqlite::Row<'_>) -> rusqlite::Result<SingleSessionGrant> {
    Ok(SingleSessionGrant {
        target_kind: r.get(0)?,
        target_id: r.get(1)?,
        grant_subject: r.get(2)?,
        client_id: r.get(3)?,
        session_key: r.get(4)?,
        created_at: r.get(5)?,
        last_refreshed_at: r.get(6)?,
        last_seen: r.get(7)?,
        expires_at: r.get(8)?,
    })
}

pub fn get_single_session_grant(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    grant_subject: &str,
) -> Result<Option<SingleSessionGrant>, DbError> {
    conn.query_row(
        "SELECT target_kind, target_id, grant_subject, client_id, session_key,
                created_at, last_refreshed_at, last_seen, expires_at
           FROM oauth_single_session_grants
          WHERE target_kind = ?1 AND target_id = ?2 AND grant_subject = ?3",
        params![target_kind, target_id, grant_subject],
        row_to_single_session_grant,
    )
    .optional()
    .map_err(db_err)
}

/// Read-only lookup of an active (non-expired) single-session grant.
/// For `target_kind == "workspace"`, also verifies the pinned row in `mcp_sessions` is active.
pub fn peek_active_single_session(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    grant_subject: &str,
    now: i64,
) -> Result<Option<SingleSessionGrant>, DbError> {
    let Some(grant) = get_single_session_grant(conn, target_kind, target_id, grant_subject)? else {
        return Ok(None);
    };
    if grant.expires_at <= now {
        return Ok(None);
    }
    if target_kind == "workspace" {
        let Some(sess) = get_session(conn, target_id, &grant.session_key)? else {
            return Ok(None);
        };
        if sess.expires_at <= now {
            return Ok(None);
        }
    }
    Ok(Some(grant))
}

fn sync_remembered_consent_pin(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    client_id: &str,
    session_key: &str,
    refreshed_at: i64,
    expires_at: i64,
) -> Result<(), DbError> {
    if client_id.is_empty() {
        return Ok(());
    }
    conn.execute(
        "UPDATE oauth_remembered_consents
            SET pinned_session_id = ?4,
                session_refreshed_at = ?5,
                session_expires_at = ?6
          WHERE target_kind = ?1
            AND target_id = ?2
            AND client_id = ?3
            AND single_session = 1
            AND revoked_at IS NULL",
        params![
            target_kind,
            target_id,
            client_id,
            session_key,
            refreshed_at,
            expires_at,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Resolve, 5h-refresh, or >24h-rollover an authorized OAuth `Single session` grant
/// for a workspace MCP listener (T-28.2 / D45):
/// - Newly issued or rolled-over sessions have a 24-hour TTL (`SINGLE_SESSION_TTL_MS`).
/// - While active (`expires_at > now`), `last_seen` & `expires_at` are refreshed only once
///   every 5 hours (`SINGLE_SESSION_REFRESH_INTERVAL_MS`) on activity.
/// - Once expired (`expires_at <= now`, i.e. >24h without access/active process), the old
///   session is cleaned up (reopening abandoned tickets) and a brand-new 24h session is issued.
#[allow(clippy::too_many_arguments)]
pub fn resolve_workspace_single_session(
    conn: &Connection,
    workspace_id: &str,
    grant_subject: &str,
    client_id: &str,
    agent_id_override: Option<&str>,
    protocol_version: &str,
    now: i64,
) -> Result<SingleSessionResolution, TicketError> {
    let existing_grant = get_single_session_grant(conn, "workspace", workspace_id, grant_subject)
        .map_err(TicketError::Db)?;

    let (_, reopened_tickets) = expire_idle_sessions(conn, now)?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| TicketError::Db(db_err(e)))?;
    let tx_res: Result<SingleSessionResolution, TicketError> = (|| {
        let current_grant =
            get_single_session_grant(conn, "workspace", workspace_id, grant_subject)
                .map_err(TicketError::Db)?;
        let current_active_session = match &current_grant {
            Some(g) if g.expires_at > now => get_session(conn, workspace_id, &g.session_key)
                .map_err(TicketError::Db)?
                .filter(|s| s.expires_at > now),
            _ => None,
        };
        if let (Some(grant), Some(sess)) = (current_grant.as_ref(), current_active_session) {
            let effective_expires = grant.expires_at.min(sess.expires_at);
            let due_for_refresh =
                now.saturating_sub(grant.last_refreshed_at) >= SINGLE_SESSION_REFRESH_INTERVAL_MS;
            if due_for_refresh {
                let next_expires = now.saturating_add(SINGLE_SESSION_TTL_MS);
                let id_hash = hash_session_id(workspace_id, &grant.session_key);
                conn.execute(
                    "UPDATE mcp_sessions
                        SET idle_ttl_ms = ?1,
                            last_seen = ?2,
                            expires_at = ?3,
                            protocol_version = ?4,
                            agent_id = COALESCE(?5, agent_id)
                      WHERE id_hash = ?6 AND workspace_id = ?7",
                    params![
                        SINGLE_SESSION_TTL_MS,
                        now,
                        next_expires,
                        protocol_version,
                        agent_id_override,
                        id_hash,
                        workspace_id,
                    ],
                )
                .map_err(|e| TicketError::Db(db_err(e)))?;
                conn.execute(
                    "UPDATE oauth_single_session_grants
                        SET last_refreshed_at = ?1,
                            last_seen = ?1,
                            expires_at = ?2,
                            client_id = CASE WHEN ?3 != '' THEN ?3 ELSE client_id END
                      WHERE target_kind = 'workspace' AND target_id = ?4 AND grant_subject = ?5",
                    params![now, next_expires, client_id, workspace_id, grant_subject],
                )
                .map_err(|e| TicketError::Db(db_err(e)))?;
                let eff_client = if client_id.is_empty() {
                    grant.client_id.as_str()
                } else {
                    client_id
                };
                sync_remembered_consent_pin(
                    conn,
                    "workspace",
                    workspace_id,
                    eff_client,
                    &grant.session_key,
                    now,
                    next_expires,
                )
                .map_err(TicketError::Db)?;
                return Ok(SingleSessionResolution {
                    session_key: grant.session_key.clone(),
                    created_at: grant.created_at,
                    last_refreshed_at: now,
                    last_seen: now,
                    expires_at: next_expires,
                    newly_issued: false,
                    rolled_over: false,
                    previous_session_key: None,
                    refreshed: true,
                    reopened_tickets,
                });
            }

            return Ok(SingleSessionResolution {
                session_key: grant.session_key.clone(),
                created_at: grant.created_at,
                last_refreshed_at: grant.last_refreshed_at,
                last_seen: grant.last_seen,
                expires_at: effective_expires,
                newly_issued: false,
                rolled_over: false,
                previous_session_key: None,
                refreshed: false,
                reopened_tickets,
            });
        }

        // Either first access or >24h expiry rollover: clean up any lingering old session row and mint a new 24h session.
        let previous_session_key = existing_grant
            .as_ref()
            .or(current_grant.as_ref())
            .map(|g| g.session_key.clone());
        let rolled_over = previous_session_key.is_some();
        if let Some(ref old_key) = previous_session_key {
            let old_hash = hash_session_id(workspace_id, old_key);
            conn.execute(
                "DELETE FROM mcp_sessions WHERE id_hash = ?1 AND workspace_id = ?2",
                params![old_hash, workspace_id],
            )
            .map_err(|e| TicketError::Db(db_err(e)))?;
        }

        let new_key = new_uuid();
        let expires_at = now.saturating_add(SINGLE_SESSION_TTL_MS);
        let agent_label = agent_id_override
            .map(str::to_string)
            .unwrap_or_else(|| format!("session:{new_key}"));

        upsert_session(
            conn,
            workspace_id,
            &new_key,
            SOURCE_BODY_UUID,
            Some(&agent_label),
            protocol_version,
            SINGLE_SESSION_TTL_MS,
            now,
        )
        .map_err(TicketError::Db)?;

        conn.execute(
            "INSERT INTO oauth_single_session_grants (
                 target_kind, target_id, grant_subject, client_id, session_key,
                 created_at, last_refreshed_at, last_seen, expires_at
             ) VALUES ('workspace', ?1, ?2, ?3, ?4, ?5, ?5, ?5, ?6)
             ON CONFLICT(target_kind, target_id, grant_subject) DO UPDATE SET
                 client_id = excluded.client_id,
                 session_key = excluded.session_key,
                 created_at = excluded.created_at,
                 last_refreshed_at = excluded.last_refreshed_at,
                 last_seen = excluded.last_seen,
                 expires_at = excluded.expires_at",
            params![
                workspace_id,
                grant_subject,
                client_id,
                &new_key,
                now,
                expires_at,
            ],
        )
        .map_err(|e| TicketError::Db(db_err(e)))?;

        sync_remembered_consent_pin(
            conn,
            "workspace",
            workspace_id,
            client_id,
            &new_key,
            now,
            expires_at,
        )
        .map_err(TicketError::Db)?;

        if rolled_over {
            audit(
                conn,
                "system",
                Some(grant_subject),
                "oauth.single_session_rollover",
                Some(workspace_id),
                Some("mcp_session"),
                Some(&new_key),
                &serde_json::json!({
                    "client_id": client_id,
                    "previous_session_key": previous_session_key,
                    "new_session_key": new_key,
                    "ttl_ms": SINGLE_SESSION_TTL_MS,
                })
                .to_string(),
                now,
            )?;
        }

        Ok(SingleSessionResolution {
            session_key: new_key,
            created_at: now,
            last_refreshed_at: now,
            last_seen: now,
            expires_at,
            newly_issued: true,
            rolled_over,
            previous_session_key,
            refreshed: false,
            reopened_tickets,
        })
    })();
    match tx_res {
        Ok(res) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| TicketError::Db(db_err(e)))?;
            Ok(res)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Resolve, 5h-refresh, or >24h-rollover an authorized OAuth `Single session` grant
/// for a standalone Proxy Hub instance (T-28.2 / D45).
pub fn resolve_proxy_single_session(
    conn: &Connection,
    proxy_id: &str,
    grant_subject: &str,
    client_id: &str,
    now: i64,
) -> Result<SingleSessionResolution, DbError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(db_err)?;
    let tx_res: Result<SingleSessionResolution, DbError> = (|| {
        let existing = get_single_session_grant(conn, "proxy", proxy_id, grant_subject)?;

        if let Some(grant) = existing.as_ref()
            && grant.expires_at > now
        {
            let due_for_refresh =
                now.saturating_sub(grant.last_refreshed_at) >= SINGLE_SESSION_REFRESH_INTERVAL_MS;
            if due_for_refresh {
                let next_expires = now.saturating_add(SINGLE_SESSION_TTL_MS);
                conn.execute(
                    "UPDATE oauth_single_session_grants
                        SET last_refreshed_at = ?1,
                            last_seen = ?1,
                            expires_at = ?2,
                            client_id = CASE WHEN ?3 != '' THEN ?3 ELSE client_id END
                      WHERE target_kind = 'proxy' AND target_id = ?4 AND grant_subject = ?5",
                    params![now, next_expires, client_id, proxy_id, grant_subject],
                )
                .map_err(db_err)?;
                let eff_client = if client_id.is_empty() {
                    grant.client_id.as_str()
                } else {
                    client_id
                };
                sync_remembered_consent_pin(
                    conn,
                    "proxy",
                    proxy_id,
                    eff_client,
                    &grant.session_key,
                    now,
                    next_expires,
                )?;
                return Ok(SingleSessionResolution {
                    session_key: grant.session_key.clone(),
                    created_at: grant.created_at,
                    last_refreshed_at: now,
                    last_seen: now,
                    expires_at: next_expires,
                    newly_issued: false,
                    rolled_over: false,
                    previous_session_key: None,
                    refreshed: true,
                    reopened_tickets: Vec::new(),
                });
            }
            return Ok(SingleSessionResolution {
                session_key: grant.session_key.clone(),
                created_at: grant.created_at,
                last_refreshed_at: grant.last_refreshed_at,
                last_seen: grant.last_seen,
                expires_at: grant.expires_at,
                newly_issued: false,
                rolled_over: false,
                previous_session_key: None,
                refreshed: false,
                reopened_tickets: Vec::new(),
            });
        }

        let previous_session_key = existing.map(|g| g.session_key);
        let rolled_over = previous_session_key.is_some();
        let new_key = new_uuid();
        let expires_at = now.saturating_add(SINGLE_SESSION_TTL_MS);

        conn.execute(
            "DELETE FROM oauth_single_session_grants WHERE target_kind = 'proxy' AND expires_at <= ?1",
            params![now],
        )
        .map_err(db_err)?;

        conn.execute(
            "INSERT INTO oauth_single_session_grants (
                 target_kind, target_id, grant_subject, client_id, session_key,
                 created_at, last_refreshed_at, last_seen, expires_at
             ) VALUES ('proxy', ?1, ?2, ?3, ?4, ?5, ?5, ?5, ?6)
             ON CONFLICT(target_kind, target_id, grant_subject) DO UPDATE SET
                 client_id = excluded.client_id,
                 session_key = excluded.session_key,
                 created_at = excluded.created_at,
                 last_refreshed_at = excluded.last_refreshed_at,
                 last_seen = excluded.last_seen,
                 expires_at = excluded.expires_at",
            params![
                proxy_id,
                grant_subject,
                client_id,
                &new_key,
                now,
                expires_at
            ],
        )
        .map_err(db_err)?;

        sync_remembered_consent_pin(
            conn, "proxy", proxy_id, client_id, &new_key, now, expires_at,
        )?;

        Ok(SingleSessionResolution {
            session_key: new_key,
            created_at: now,
            last_refreshed_at: now,
            last_seen: now,
            expires_at,
            newly_issued: true,
            rolled_over,
            previous_session_key,
            refreshed: false,
            reopened_tickets: Vec::new(),
        })
    })();
    match tx_res {
        Ok(res) => {
            conn.execute_batch("COMMIT;").map_err(db_err)?;
            Ok(res)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

fn session_has_active_db_process(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
) -> Result<bool, DbError> {
    let active_ticket: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM tickets
              WHERE workspace_id = ?1
                AND (
                    (mcp_session_id = ?2 AND state IN ('claimed','in_progress','pending','unfinished'))
                    OR (created_by_session_id = ?2 AND state IN ('requested','emergency'))
                )
              LIMIT 1",
            params![workspace_id, session_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    if active_ticket.is_some() {
        return Ok(true);
    }
    let active_op: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM operations
              WHERE workspace_id = ?1 AND state IN ('queued','running')
              LIMIT 1",
            params![workspace_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    Ok(active_op.is_some())
}

/// Janitor helper (T-28.2 / D45): for every non-expired workspace `Single session` grant
/// whose last refresh is at least `SINGLE_SESSION_REFRESH_INTERVAL_MS` (5 hours) old,
/// extend `last_seen` & `expires_at` (`now + 24h`) ONLY while an active process exists
/// on that session (active ticket, queued/running operation, or running job/command passed
/// in `active_runtime_sessions`). Disconnected idle sessions are NOT refreshed so they
/// expire cleanly at 24h without accumulating garbage.
pub fn refresh_due_active_single_sessions(
    conn: &Connection,
    now: i64,
    active_runtime_sessions: &HashSet<(String, String)>,
) -> Result<u32, DbError> {
    let mut due: Vec<SingleSessionGrant> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT target_kind, target_id, grant_subject, client_id, session_key,
                        created_at, last_refreshed_at, last_seen, expires_at
                   FROM oauth_single_session_grants
                  WHERE target_kind = 'workspace'
                    AND expires_at > ?1
                    AND (?1 - last_refreshed_at) >= ?2",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![now, SINGLE_SESSION_REFRESH_INTERVAL_MS],
                row_to_single_session_grant,
            )
            .map_err(db_err)?;
        for r in rows {
            due.push(r.map_err(db_err)?);
        }
    }

    if due.is_empty() {
        return Ok(0);
    }
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(db_err)?;
    let tx_res: Result<u32, DbError> = (|| {
        let mut refreshed = 0u32;
        let next_expires = now.saturating_add(SINGLE_SESSION_TTL_MS);
        for g in due {
            let has_runtime =
                active_runtime_sessions.contains(&(g.target_id.clone(), g.session_key.clone()));
            let has_db = if has_runtime {
                true
            } else {
                session_has_active_db_process(conn, &g.target_id, &g.session_key)?
            };
            if !has_db {
                continue;
            }
            let id_hash = hash_session_id(&g.target_id, &g.session_key);
            let updated = conn
                .execute(
                    "UPDATE mcp_sessions
                        SET last_seen = ?1, expires_at = ?2, idle_ttl_ms = ?3
                      WHERE id_hash = ?4 AND workspace_id = ?5 AND expires_at > ?1",
                    params![
                        now,
                        next_expires,
                        SINGLE_SESSION_TTL_MS,
                        id_hash,
                        &g.target_id
                    ],
                )
                .map_err(db_err)?;
            if updated == 0 {
                continue;
            }
            conn.execute(
                "UPDATE oauth_single_session_grants
                    SET last_refreshed_at = ?1, last_seen = ?1, expires_at = ?2
                  WHERE target_kind = 'workspace' AND target_id = ?3 AND grant_subject = ?4",
                params![now, next_expires, &g.target_id, &g.grant_subject],
            )
            .map_err(db_err)?;
            sync_remembered_consent_pin(
                conn,
                "workspace",
                &g.target_id,
                &g.client_id,
                &g.session_key,
                now,
                next_expires,
            )?;
            refreshed += 1;
        }
        Ok(refreshed)
    })();
    match tx_res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(db_err)?;
            Ok(n)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

fn row_to_session(row: &rusqlite::Row) -> rusqlite::Result<McpSessionRecord> {
    Ok(McpSessionRecord {
        workspace_id: row.get(0)?,
        session_key: row.get(1)?,
        session_source: row.get(2)?,
        alias: row.get(3)?,
        agent_id: row.get(4)?,
        protocol_version: row.get(5)?,
        idle_ttl_ms: row.get(6)?,
        created_at: row.get(7)?,
        last_seen: row.get(8)?,
        expires_at: row.get(9)?,
        knowledge_write_delegated: row.get::<_, i64>(10)? != 0,
        ticket_create_delegated: row.get::<_, i64>(11)? != 0,
        lsp_exec_delegated: row.get::<_, i64>(12)? != 0,
        active_tickets: row.get::<_, i64>(13)? as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::{
        DEFAULT_WORKSPACE, create_ticket_with_refs, get_ticket, try_claim_with_session,
    };

    fn test_db() -> (std::path::PathBuf, Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-msess-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db = Db::open(&path).unwrap();
        migrate(&db, &path, &dir.join("b"), 1).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db)
    }

    #[test]
    fn uuid_and_alias_validation() {
        assert!(is_valid_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_valid_uuid("not-a-uuid"));
        assert!(!is_valid_uuid("550e8400e29b41d4a716446655440000"));
        assert_eq!(normalize_alias("  Planner  ").unwrap(), "Planner");
        assert_eq!(normalize_alias("").unwrap(), "");
        assert!(normalize_alias("<script>").is_err());
        assert!(normalize_alias(&"a".repeat(49)).is_err());
    }

    #[test]
    fn session_upsert_alias_and_idle_expiry_reopens_tickets() {
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 10_000;

        let s = upsert_session(
            c,
            DEFAULT_WORKSPACE,
            "550e8400-e29b-41d4-a716-446655440000",
            SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        assert_eq!(s.expires_at, now + BODY_UUID_SESSION_IDLE_MS);

        let aliased = set_alias(
            c,
            DEFAULT_WORKSPACE,
            &s.session_key,
            "Planner",
            "oauth",
            Some("agent-1"),
            now + 100,
        )
        .unwrap()
        .unwrap();
        assert_eq!(aliased.alias, "Planner");

        let t = create_ticket_with_refs(
            c,
            DEFAULT_WORKSPACE,
            "Work item",
            "",
            r#"["src/lib.rs"]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
        .unwrap();
        let claimed = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "agent-1",
            Some(&s.session_key),
            now + 200,
            BODY_UUID_SESSION_IDLE_MS * 2,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            claimed.mcp_session_id.as_deref(),
            Some(s.session_key.as_str())
        );

        // Before 1h idle deadline -> still active
        let (exp_early, reopened_early) =
            expire_idle_sessions(c, now + BODY_UUID_SESSION_IDLE_MS - 1).unwrap();
        assert_eq!(exp_early, 0);
        assert!(reopened_early.is_empty());

        // After 1h idle deadline -> session evicted and ticket reopened to `open`
        let (exp_late, reopened_late) =
            expire_idle_sessions(c, now + BODY_UUID_SESSION_IDLE_MS + 1).unwrap();
        assert_eq!(exp_late, 1);
        assert_eq!(reopened_late.len(), 1);
        assert_eq!(reopened_late[0].1, t.id);

        let after = get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap().unwrap();
        assert_eq!(after.state, "open");
        assert!(after.owner_agent.is_none());
        assert!(after.mcp_session_id.is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn session_ticket_create_delegation_grant_and_revoke() {
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 50_000;
        let sid = "770e8400-e29b-41d4-a716-446655440000";

        let s = upsert_session(
            c,
            DEFAULT_WORKSPACE,
            sid,
            SOURCE_BODY_UUID,
            Some("lead-agent"),
            "2025-06-18",
            BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        assert!(!s.ticket_create_delegated);
        assert!(!has_ticket_create_delegate(c, DEFAULT_WORKSPACE, sid, now + 1).unwrap());

        let granted = set_ticket_create_delegate(
            c,
            DEFAULT_WORKSPACE,
            sid,
            true,
            "user",
            Some("operator"),
            now + 10,
        )
        .unwrap()
        .unwrap();
        assert!(granted.ticket_create_delegated);
        assert!(has_ticket_create_delegate(c, DEFAULT_WORKSPACE, sid, now + 11).unwrap());

        // Expired session returns false even if flag was 1
        assert!(
            !has_ticket_create_delegate(
                c,
                DEFAULT_WORKSPACE,
                sid,
                now + BODY_UUID_SESSION_IDLE_MS + 1
            )
            .unwrap()
        );

        let revoked = set_ticket_create_delegate(
            c,
            DEFAULT_WORKSPACE,
            sid,
            false,
            "user",
            Some("operator"),
            now + 20,
        )
        .unwrap()
        .unwrap();
        assert!(!revoked.ticket_create_delegated);
        assert!(!has_ticket_create_delegate(c, DEFAULT_WORKSPACE, sid, now + 21).unwrap());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn session_lsp_exec_delegation_grant_and_revoke() {
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 60_000;
        let sid = "880e8400-e29b-41d4-a716-446655440000";

        let s = upsert_session(
            c,
            DEFAULT_WORKSPACE,
            sid,
            SOURCE_BODY_UUID,
            Some("agent-lsp"),
            "2025-06-18",
            BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        assert!(!s.lsp_exec_delegated);
        assert!(!has_lsp_exec_delegate(c, DEFAULT_WORKSPACE, sid, now + 1).unwrap());

        let granted = set_lsp_exec_delegate(
            c,
            DEFAULT_WORKSPACE,
            sid,
            true,
            "user",
            Some("operator"),
            now + 10,
        )
        .unwrap()
        .unwrap();
        assert!(granted.lsp_exec_delegated);
        assert!(has_lsp_exec_delegate(c, DEFAULT_WORKSPACE, sid, now + 11).unwrap());

        assert!(
            !has_lsp_exec_delegate(
                c,
                DEFAULT_WORKSPACE,
                sid,
                now + BODY_UUID_SESSION_IDLE_MS + 1
            )
            .unwrap()
        );

        let revoked = set_lsp_exec_delegate(
            c,
            DEFAULT_WORKSPACE,
            sid,
            false,
            "user",
            Some("operator"),
            now + 20,
        )
        .unwrap()
        .unwrap();
        assert!(!revoked.lsp_exec_delegated);
        assert!(!has_lsp_exec_delegate(c, DEFAULT_WORKSPACE, sid, now + 21).unwrap());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f22_idle_expired_creator_session_releases_requested_and_emergency_ownership() {
        use crate::tickets::{TicketRequestInput, create_ticket_request};
        use mcp_studio_core::tickets::RequestUrgency;
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 80_000;
        let creator_sid = "aaaa1111-2222-4333-8444-555555555555";
        let other_sid = "bbbb1111-2222-4333-8444-555555555555";

        upsert_session(
            c,
            DEFAULT_WORKSPACE,
            creator_sid,
            SOURCE_BODY_UUID,
            Some("worker-1"),
            "2025-06-18",
            BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();

        let req_ticket = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Creator idle bug",
                description: "",
                ticket_type: mcp_studio_core::tickets::TicketCategory::Bugfix,
                reason: "panic on empty input",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: creator_sid,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/idle.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 10,
        )
        .unwrap();
        assert_eq!(req_ticket.state, "requested");
        assert_eq!(
            req_ticket.created_by_session_id.as_deref(),
            Some(creator_sid)
        );

        // Idle expiry of creator_sid opens the ticket and clears `created_by_session_id`
        let (expired, reopened) =
            expire_idle_sessions(c, now + BODY_UUID_SESSION_IDLE_MS + 100).unwrap();
        assert_eq!(expired, 1);
        assert!(reopened.iter().any(|(_, tid)| tid == &req_ticket.id));

        let after = get_ticket(c, DEFAULT_WORKSPACE, &req_ticket.id)
            .unwrap()
            .unwrap();
        assert_eq!(after.state, "open");
        assert!(after.created_by_session_id.is_none());

        // Another worker session can now claim it cleanly
        let claimed = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &req_ticket.id,
            "worker-2",
            Some(other_sid),
            now + BODY_UUID_SESSION_IDLE_MS + 200,
            30_000,
        )
        .unwrap();
        assert!(claimed.is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f28_single_session_24h_ttl_5h_refresh_and_rollover() {
        let (_dir, db) = test_db();
        let c = db.conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let t0 = 10_000_000i64;
        let subj = "user:1:dcr-cli-ss";
        let client_id = "dcr-cli-ss";

        // Seed a remembered consent with single_session = true to verify pin synchronization.
        crate::auth::upsert_remembered_consent(
            c,
            &crate::auth::UpsertRememberedConsent {
                target_kind: "workspace",
                target_id: DEFAULT_WORKSPACE,
                user_id: 1,
                client_id,
                redirect_uri: "https://client.example/cb",
                resource: "https://mcp.example/mcp",
                scopes: &["tools:read".to_string()],
                single_session: true,
                now: t0,
            },
        )
        .unwrap();

        // 1. Initial resolve mints a session with 24h TTL.
        let r0 = resolve_workspace_single_session(
            c,
            DEFAULT_WORKSPACE,
            subj,
            client_id,
            None,
            "2025-11-25",
            t0,
        )
        .unwrap();
        assert!(r0.newly_issued);
        assert!(!r0.rolled_over);
        assert!(!r0.refreshed);
        assert_eq!(r0.expires_at, t0 + SINGLE_SESSION_TTL_MS);
        let sess0 = get_session(c, DEFAULT_WORKSPACE, &r0.session_key)
            .unwrap()
            .unwrap();
        assert_eq!(sess0.idle_ttl_ms, SINGLE_SESSION_TTL_MS);
        assert_eq!(sess0.expires_at, t0 + SINGLE_SESSION_TTL_MS);
        let rem0 = crate::auth::find_remembered_consent(
            c,
            "workspace",
            DEFAULT_WORKSPACE,
            client_id,
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rem0.pinned_session_id.as_deref(),
            Some(r0.session_key.as_str())
        );
        assert_eq!(rem0.session_expires_at, Some(t0 + SINGLE_SESSION_TTL_MS));

        // 2. Access at +2h (< 5h) reuses same session WITHOUT extending expires_at/last_seen.
        let t_2h = t0 + 2 * 60 * 60 * 1000;
        let r1 = resolve_workspace_single_session(
            c,
            DEFAULT_WORKSPACE,
            subj,
            client_id,
            None,
            "2025-11-25",
            t_2h,
        )
        .unwrap();
        assert_eq!(r1.session_key, r0.session_key);
        assert!(!r1.newly_issued);
        assert!(!r1.refreshed);
        assert_eq!(r1.last_seen, t0);
        assert_eq!(r1.expires_at, t0 + SINGLE_SESSION_TTL_MS);

        // 3. Access at +5h refreshes last_seen & extends expires_at to t_5h + 24h.
        let t_5h = t0 + SINGLE_SESSION_REFRESH_INTERVAL_MS;
        let r2 = resolve_workspace_single_session(
            c,
            DEFAULT_WORKSPACE,
            subj,
            client_id,
            None,
            "2025-11-25",
            t_5h,
        )
        .unwrap();
        assert_eq!(r2.session_key, r0.session_key);
        assert!(!r2.newly_issued);
        assert!(r2.refreshed);
        assert_eq!(r2.last_refreshed_at, t_5h);
        assert_eq!(r2.last_seen, t_5h);
        assert_eq!(r2.expires_at, t_5h + SINGLE_SESSION_TTL_MS);
        let sess2 = get_session(c, DEFAULT_WORKSPACE, &r0.session_key)
            .unwrap()
            .unwrap();
        assert_eq!(sess2.last_seen, t_5h);
        assert_eq!(sess2.expires_at, t_5h + SINGLE_SESSION_TTL_MS);

        // 4. Janitor at +10h WITHOUT active process does NOT refresh (avoids keeping disconnected garbage).
        let t_10h = t_5h + SINGLE_SESSION_REFRESH_INTERVAL_MS;
        let empty = HashSet::new();
        assert_eq!(
            refresh_due_active_single_sessions(c, t_10h, &empty).unwrap(),
            0
        );
        assert_eq!(
            get_session(c, DEFAULT_WORKSPACE, &r0.session_key)
                .unwrap()
                .unwrap()
                .expires_at,
            t_5h + SINGLE_SESSION_TTL_MS
        );

        // 5. Janitor at +10h WITH active runtime process DOES refresh every 5h!
        let mut active_rt = HashSet::new();
        active_rt.insert((DEFAULT_WORKSPACE.to_string(), r0.session_key.clone()));
        assert_eq!(
            refresh_due_active_single_sessions(c, t_10h, &active_rt).unwrap(),
            1
        );
        let sess3 = get_session(c, DEFAULT_WORKSPACE, &r0.session_key)
            .unwrap()
            .unwrap();
        assert_eq!(sess3.last_seen, t_10h);
        assert_eq!(sess3.expires_at, t_10h + SINGLE_SESSION_TTL_MS);

        // 6. Janitor at +12h (< 5h since +10h) does NOT refresh again yet.
        let t_12h = t_10h + 2 * 60 * 60 * 1000;
        assert_eq!(
            refresh_due_active_single_sessions(c, t_12h, &active_rt).unwrap(),
            0
        );

        // 7. After > 24h without access or active process: old session is cleaned up & new 24h session is issued.
        let t_after_24h = t_10h + SINGLE_SESSION_TTL_MS + 1_000;
        let r_roll = resolve_workspace_single_session(
            c,
            DEFAULT_WORKSPACE,
            subj,
            client_id,
            None,
            "2025-11-25",
            t_after_24h,
        )
        .unwrap();
        assert!(r_roll.newly_issued);
        assert!(r_roll.rolled_over);
        assert_eq!(
            r_roll.previous_session_key.as_deref(),
            Some(r0.session_key.as_str())
        );
        assert_ne!(r_roll.session_key, r0.session_key);
        assert_eq!(r_roll.expires_at, t_after_24h + SINGLE_SESSION_TTL_MS);

        // Old session row was removed; new session row is active.
        assert!(
            get_session(c, DEFAULT_WORKSPACE, &r0.session_key)
                .unwrap()
                .is_none()
        );
        let sess_new = get_session(c, DEFAULT_WORKSPACE, &r_roll.session_key)
            .unwrap()
            .unwrap();
        assert_eq!(sess_new.expires_at, t_after_24h + SINGLE_SESSION_TTL_MS);

        // Remembered consent pin updated to the new session.
        let rem_after = crate::auth::find_remembered_consent(
            c,
            "workspace",
            DEFAULT_WORKSPACE,
            client_id,
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rem_after.pinned_session_id.as_deref(),
            Some(r_roll.session_key.as_str())
        );
        assert_eq!(
            rem_after.session_expires_at,
            Some(t_after_24h + SINGLE_SESSION_TTL_MS)
        );
    }

    #[test]
    fn f28_proxy_single_session_24h_ttl_5h_refresh_and_rollover() {
        let (_dir, db) = test_db();
        let c = db.conn();
        let t0 = 20_000_000i64;
        let px = "px-single-test";
        let subj = "user:1:dcr-px-1";
        let cid = "dcr-px-1";

        let r0 = resolve_proxy_single_session(c, px, subj, cid, t0).unwrap();
        assert!(r0.newly_issued);
        assert!(!r0.rolled_over);
        assert_eq!(r0.expires_at, t0 + SINGLE_SESSION_TTL_MS);

        let r1 = resolve_proxy_single_session(c, px, subj, cid, t0 + 60_000).unwrap();
        assert_eq!(r1.session_key, r0.session_key);
        assert!(!r1.refreshed);
        assert_eq!(r1.expires_at, t0 + SINGLE_SESSION_TTL_MS);

        let t5 = t0 + SINGLE_SESSION_REFRESH_INTERVAL_MS;
        let r2 = resolve_proxy_single_session(c, px, subj, cid, t5).unwrap();
        assert_eq!(r2.session_key, r0.session_key);
        assert!(r2.refreshed);
        assert_eq!(r2.expires_at, t5 + SINGLE_SESSION_TTL_MS);

        let t_exp = t5 + SINGLE_SESSION_TTL_MS + 1;
        let r3 = resolve_proxy_single_session(c, px, subj, cid, t_exp).unwrap();
        assert!(r3.newly_issued);
        assert!(r3.rolled_over);
        assert_ne!(r3.session_key, r0.session_key);
        assert_eq!(r3.expires_at, t_exp + SINGLE_SESSION_TTL_MS);
    }

    #[test]
    fn p1_session_queries_fail_closed_when_table_missing() {
        let (dir, db) = test_db();
        let c = db.conn();
        c.execute_batch("DROP TABLE mcp_sessions;").unwrap();

        assert!(matches!(
            count_active_sessions_by_workspace(c, 1_000),
            Err(DbError::Sql(_))
        ));
        assert!(matches!(alias_map(c, "ws-dev-0001"), Err(DbError::Sql(_))));
        assert!(matches!(
            expire_idle_sessions(c, 1_000),
            Err(TicketError::Db(DbError::Sql(_)))
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_perf_1_1_expire_idle_sessions_precheck_cleans_grants_and_remembered_consents() {
        let (dir, db) = test_db();
        let c = db.conn();
        let t0 = 100_000i64;

        // Nothing expired yet -> fast read pre-check returns cleanly without error.
        assert_eq!(expire_idle_sessions(c, t0).unwrap(), (0, Vec::new()));

        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();

        // Seed only an expired single-session grant (no expired mcp_sessions row).
        c.execute(
            "INSERT INTO oauth_single_session_grants (
                 target_kind, target_id, grant_subject, client_id, session_key,
                 created_at, last_refreshed_at, last_seen, expires_at
             ) VALUES ('proxy', 'px-1', 'user:1:c1', 'c1', 'sid-exp', 100, 100, 100, ?1)",
            params![t0],
        )
        .unwrap();
        let (expired_sessions, reopened) = expire_idle_sessions(c, t0).unwrap();
        assert_eq!(expired_sessions, 0);
        assert!(reopened.is_empty());
        let grant_count: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grant_count, 0);

        // Seed only a remembered consent with an expired pinned session.
        crate::auth::upsert_remembered_consent(
            c,
            &crate::auth::UpsertRememberedConsent {
                target_kind: "workspace",
                target_id: DEFAULT_WORKSPACE,
                user_id: 1,
                client_id: "c-pin",
                redirect_uri: "https://client.example/cb",
                resource: "https://mcp.example/mcp",
                scopes: &["tools:read".to_string()],
                single_session: true,
                now: t0,
            },
        )
        .unwrap();
        sync_remembered_consent_pin(
            c,
            "workspace",
            DEFAULT_WORKSPACE,
            "c-pin",
            "sid-pin-exp",
            t0,
            t0 + 10,
        )
        .unwrap();
        assert_eq!(expire_idle_sessions(c, t0 + 9).unwrap(), (0, Vec::new()));
        let rem_before = crate::auth::find_remembered_consent(
            c,
            "workspace",
            DEFAULT_WORKSPACE,
            "c-pin",
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .unwrap();
        assert_eq!(rem_before.pinned_session_id.as_deref(), Some("sid-pin-exp"));

        assert_eq!(expire_idle_sessions(c, t0 + 10).unwrap(), (0, Vec::new()));
        let rem_after = crate::auth::find_remembered_consent(
            c,
            "workspace",
            DEFAULT_WORKSPACE,
            "c-pin",
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .unwrap();
        assert!(rem_after.pinned_session_id.is_none());
        assert!(rem_after.session_expires_at.is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_perf_1_3_touch_or_upsert_session_light_preserves_alias_and_agent_id() {
        let (dir, db) = test_db();
        let c = db.conn();
        let sid = "990e8400-e29b-41d4-a716-446655440000";
        let t0 = 50_000i64;

        touch_or_upsert_session_light(
            c,
            DEFAULT_WORKSPACE,
            sid,
            SOURCE_BODY_UUID,
            Some("worker-alpha"),
            "2025-11-25",
            BODY_UUID_SESSION_IDLE_MS,
            t0,
        )
        .unwrap();
        set_alias(
            c,
            DEFAULT_WORKSPACE,
            sid,
            "Builder",
            "oauth",
            Some("worker-alpha"),
            t0 + 10,
        )
        .unwrap()
        .unwrap();

        // Refreshing with agent_id = None preserves existing agent_id, alias, and created_at.
        touch_or_upsert_session_light(
            c,
            DEFAULT_WORKSPACE,
            sid,
            SOURCE_BODY_UUID,
            None,
            "2025-11-25",
            BODY_UUID_SESSION_IDLE_MS,
            t0 + 40_000,
        )
        .unwrap();

        let rec = get_session(c, DEFAULT_WORKSPACE, sid).unwrap().unwrap();
        assert_eq!(rec.alias, "Builder");
        assert_eq!(rec.agent_id.as_deref(), Some("worker-alpha"));
        assert_eq!(rec.created_at, t0);
        assert_eq!(rec.last_seen, t0 + 40_000);
        assert_eq!(rec.expires_at, t0 + 40_000 + BODY_UUID_SESSION_IDLE_MS);

        std::fs::remove_dir_all(&dir).ok();
    }
}
