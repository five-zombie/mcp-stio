//! Persistent MCP agent session tracking (Phase 9 / D29 / T-9.9):
//! - `Mcp-Session-Id` header sessions: idle TTL 20 minutes (`HEADER_SESSION_IDLE_MS`)
//! - Body `session-id` UUID sessions: idle TTL 1 hour (`BODY_UUID_SESSION_IDLE_MS`),
//!   winning over `Mcp-Session-Id` when both are present.
//! - Human-friendly session `alias` (e.g. "Sinta") set via MCP `session.alias` or Dashboard rename.
//! - Idle expiration automatically removes expired sessions and reopens any active tickets
//!   still bound to them (releasing `ticket_locks` and recording `audit_log`).

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{DbError, map_sql_err};
use crate::tickets::{TicketError, audit, commit_or_rollback, release_ticket_locks};

/// Idle timeout for `Mcp-Session-Id` HTTP header sessions (20 minutes).
pub const HEADER_SESSION_IDLE_MS: i64 = 20 * 60 * 1000;

/// Idle timeout for explicit UUID `session-id` in the request body (1 hour).
pub const BODY_UUID_SESSION_IDLE_MS: i64 = 60 * 60 * 1000;

/// Maximum length for a human-friendly session alias (e.g. "Sinta").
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

/// Grant or revoke per-session LSP execution delegation (`LspSidecarSource` / `LspStdioSession`)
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
pub fn count_active_sessions_by_workspace(conn: &Connection, now: i64) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT workspace_id, COUNT(*) FROM mcp_sessions
         WHERE expires_at > ?1
         GROUP BY workspace_id",
    ) && let Ok(rows) = stmt.query_map(params![now], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u32))
    }) {
        for (ws_id, count) in rows.flatten() {
            map.insert(ws_id, count);
        }
    }
    map
}

/// Map `session_key -> non-empty alias` for a workspace (used to enrich ticket responses).
pub fn alias_map(conn: &Connection, workspace_id: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT session_key, alias FROM mcp_sessions
         WHERE workspace_id = ?1 AND session_key != '' AND alias != ''",
    ) && let Ok(rows) = stmt.query_map(params![workspace_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        for (k, v) in rows.flatten() {
            map.insert(k, v);
        }
    }
    map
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
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, state FROM tickets
                             WHERE workspace_id = ?1 AND mcp_session_id = ?2
                               AND state IN ('claimed','in_progress','pending','blocked','unfinished','review')",
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                    let rows = stmt
                        .query_map(params![&ws_id, &session_key], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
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
                                 mcp_session_id = NULL, claim_expires_at = NULL, updated_at = ?1
                             WHERE workspace_id = ?2 AND id = ?3",
                            params![now, &ws_id, &tid],
                        )
                        .map_err(|e| TicketError::Db(db_err(e)))?;
                        reopened.push((ws_id.clone(), tid.clone()));
                    }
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
        }

        Ok((expired_count, reopened))
    })();
    commit_or_rollback(conn, result)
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
        assert_eq!(normalize_alias("  Sinta  ").unwrap(), "Sinta");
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
            "Sinta",
            "oauth",
            Some("agent-1"),
            now + 100,
        )
        .unwrap()
        .unwrap();
        assert_eq!(aliased.alias, "Sinta");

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
}
