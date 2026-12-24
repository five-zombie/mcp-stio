//! Refactor split lifecycle guards (`AUD-D40-06`, `AUD-D40-07`, `FR-18.10`): the deferred
//! blocked-ticket scope apply when the split completes, and the foreign-lock lookup that
//! gates automatic emergency escalation.

use mcp_studio_core::ticket_refactor::derive_blocked_ticket_scope_expansion;

use super::*;

/// A `ticket_locks` row on a split target path held by a ticket owned by a session other than
/// the requester's.
pub(super) struct ForeignTargetLock {
    pub holder_ticket_id: String,
    pub holder_session_id: Option<String>,
    pub path: String,
}

impl ForeignTargetLock {
    pub(super) fn format_reason(&self) -> String {
        format!(
            "target '{}' is locked by ticket '{}' owned by session '{}'",
            self.path,
            self.holder_ticket_id,
            self.holder_session_id.as_deref().unwrap_or("unknown")
        )
    }
}

/// Locate the first lock on any of `targets` held by a ticket that is not owned by `owner_sid`
/// (`AUD-D40-07`). Locks held by the requester's own tickets are not foreign: the D40
/// anti-self-locking pause releases them when the split is claimed.
pub(super) fn find_foreign_target_lock(
    conn: &Connection,
    ws: &str,
    targets: &[FileTarget],
    owner_sid: Option<&str>,
) -> Result<Option<ForeignTargetLock>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT l.ticket_id, l.path, t.mcp_session_id
             FROM ticket_locks l
             JOIN tickets t ON t.workspace_id = l.workspace_id AND t.id = l.ticket_id
             WHERE l.workspace_id = ?1 AND l.path = ?2 AND t.mcp_session_id IS NOT ?3
             LIMIT 1",
        )
        .map_err(|e| from_db(db_err(e)))?;
    for target in targets {
        let holder: Option<(String, String, Option<String>)> = stmt
            .query_row(params![ws, target.path, owner_sid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()
            .map_err(|e| from_db(db_err(e)))?;
        if let Some((holder_ticket_id, path, holder_session_id)) = holder {
            return Ok(Some(ForeignTargetLock {
                holder_ticket_id,
                holder_session_id,
                path,
            }));
        }
    }
    Ok(None)
}

/// Widen the blocked ticket `A`'s `files_json` with the `op: "create"` targets of the completed
/// refactor split `B` (`split`) inside the `B -> Done` transaction (`AUD-D40-06`).
///
/// The widening is applied only after `B` has verified applied edits for the additions; otherwise
/// it is skipped and audited so `A.files_json` stays intact. Returns `true` when `A.files_json`
/// was widened.
pub(super) fn apply_deferred_blocked_scope_expansion(
    conn: &Connection,
    ws: &str,
    split: &Ticket,
    now: i64,
) -> Result<bool, TicketError> {
    let Some(blocked_id) = split.blocked_ticket_id.as_deref() else {
        return Ok(false);
    };
    let Some(blocked) = get_ticket(conn, ws, blocked_id)? else {
        return Ok(false);
    };
    let blocked_targets = parse_ticket_files_strict(&blocked.files_json)?;
    let split_targets = parse_ticket_files_strict(&split.files_json)?;
    let (additions, merged) =
        derive_blocked_ticket_scope_expansion(&blocked_targets, &split_targets)
            .map_err(|e| TicketError::InvalidRequest(e.to_string()))?;
    if additions.is_empty() {
        return Ok(false);
    }
    if !verify_ticket_applied_for_targets(conn, ws, &split.id, &additions)? {
        audit(
            conn,
            "system",
            None,
            "ticket.blocked_scope_expansion_skipped",
            Some(ws),
            Some("ticket"),
            Some(blocked_id),
            &serde_json::json!({
                "split_ticket_id": split.id,
                "additions": additions,
                "reason": "applied edits not verified",
            })
            .to_string(),
            now,
        )?;
        insert_notice(
            conn,
            ws,
            blocked_id,
            &split.id,
            "",
            NoticeKind::ConflictEscalation.as_str(),
            &format!(
                "refactor split '{}' completed without verified applied edits; blocked scope expansion skipped",
                split.id
            ),
            now,
        )?;
        return Ok(false);
    }
    let merged_json = serde_json::to_string(&merged).map_err(|e| {
        TicketError::Db(DbError::Sql(format!(
            "failed to serialize merged files: {e}"
        )))
    })?;
    conn.execute(
        "UPDATE tickets SET files_json = ?1, updated_at = ?2
         WHERE workspace_id = ?3 AND id = ?4",
        params![merged_json, now, ws, blocked_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "system",
        None,
        "ticket.blocked_scope_expanded",
        Some(ws),
        Some("ticket"),
        Some(blocked_id),
        &serde_json::json!({
            "split_ticket_id": split.id,
            "additions": additions,
        })
        .to_string(),
        now,
    )?;
    Ok(true)
}
