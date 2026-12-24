//! Deferred blocked-ticket scope apply for completed refactor splits (`AUD-D40-06`, `FR-18.10`).

use mcp_studio_core::ticket_refactor::derive_blocked_ticket_scope_expansion;

use super::*;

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
