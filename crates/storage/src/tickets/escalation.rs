//! Automated emergency request escalation and Lead-approval provenance checks
//! (`F22`, `D40`, `AUD-D40-03`, `AUD-D40-07`).

use super::refactor_split::find_foreign_target_lock;
use super::*;

struct DueEmergencyRequest {
    ws: String,
    tid: String,
    creator_sid: Option<String>,
    title: String,
    ticket_type: Option<String>,
    files_json: String,
}

fn load_due_emergency_requests(
    conn: &Connection,
    now: i64,
) -> Result<Vec<DueEmergencyRequest>, TicketError> {
    let mut due = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT workspace_id, id, created_by_session_id, title, ticket_type, files_json
             FROM tickets
             WHERE state = 'requested'
               AND request_urgency = 'emergency'
               AND emergency_at IS NOT NULL
               AND emergency_at <= ?1",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![now], |r| {
            Ok(DueEmergencyRequest {
                ws: r.get(0)?,
                tid: r.get(1)?,
                creator_sid: r.get(2)?,
                title: r.get(3)?,
                ticket_type: r.get(4)?,
                files_json: r.get(5)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    for row in rows {
        due.push(row.map_err(|e| from_db(db_err(e)))?);
    }
    Ok(due)
}

fn refactor_topology_violation(req: &DueEmergencyRequest) -> Option<String> {
    if req.ticket_type.as_deref() != Some("refactor") {
        return None;
    }
    parse_ticket_files_strict(&req.files_json)
        .map_err(|e| e.to_string())
        .and_then(|targets| {
            validate_emergency_refactor_topology(&targets).map_err(|e| e.to_string())
        })
        .err()
}

/// AUD-D40-07: describe the first split target lock held by another session, if any.
fn foreign_lock_violation(
    conn: &Connection,
    req: &DueEmergencyRequest,
) -> Result<Option<String>, TicketError> {
    if req.ticket_type.as_deref() != Some("refactor") {
        return Ok(None);
    }
    let targets = match parse_ticket_files_strict(&req.files_json) {
        Ok(targets) => targets,
        Err(e) => return Ok(Some(e.to_string())),
    };
    Ok(find_foreign_target_lock(conn, &req.ws, &targets, req.creator_sid.as_deref())?
        .map(|lock| {
            format!(
                "target '{}' is locked by ticket '{}' owned by session '{}'; waiting for that session to release it",
                lock.path,
                lock.holder_ticket_id,
                lock.holder_session_id.as_deref().unwrap_or("unknown")
            )
        }))
}

fn block_refactor_auto_escalation(
    conn: &Connection,
    req: &DueEmergencyRequest,
    reason: &str,
    now: i64,
) -> Result<(), TicketError> {
    conn.execute(
        "UPDATE tickets
         SET emergency_at = NULL,
             escalation_paused_remaining_ms = NULL,
             updated_at = ?1
         WHERE workspace_id = ?2 AND id = ?3 AND state = 'requested'",
        params![now, &req.ws, &req.tid],
    )
    .map_err(|e| from_db(db_err(e)))?;
    insert_notice(
        conn,
        &req.ws,
        &req.tid,
        "system",
        "",
        NoticeKind::ConflictEscalation.as_str(),
        &format!(
            "auto-escalation blocked for refactor request '{}': {reason}; explicit lead approval required",
            req.title
        ),
        now,
    )?;
    audit(
        conn,
        "system",
        None,
        "ticket.emergency_escalation_blocked",
        Some(&req.ws),
        Some("ticket"),
        Some(&req.tid),
        &serde_json::json!({
            "created_by_session_id": req.creator_sid,
            "ticket_type": "refactor",
            "reason": reason,
        })
        .to_string(),
        now,
    )
    .map_err(from_db)
}

fn promote_due_emergency_request(
    conn: &Connection,
    req: &DueEmergencyRequest,
    now: i64,
) -> Result<(), TicketError> {
    conn.execute(
        "UPDATE tickets SET state = 'emergency', updated_at = ?1
         WHERE workspace_id = ?2 AND id = ?3 AND state = 'requested'",
        params![now, &req.ws, &req.tid],
    )
    .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE ticket_notices SET state = 'acked'
         WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'ticket_requested' AND state = 'pending'",
        params![&req.ws, &req.tid],
    )
    .map_err(|e| from_db(db_err(e)))?;
    insert_notice(
        conn,
        &req.ws,
        &req.tid,
        "system",
        "",
        NoticeKind::TicketEmergency.as_str(),
        &format!(
            "ticket '{}' escalated to emergency after 3-minute lead review timeout; creator session may claim and resolve it immediately",
            req.title
        ),
        now,
    )?;
    audit(
        conn,
        "system",
        None,
        "ticket.emergency_escalated",
        Some(&req.ws),
        Some("ticket"),
        Some(&req.tid),
        &serde_json::json!({
            "created_by_session_id": req.creator_sid,
            "reason": "lead_review_timeout_180s",
        })
        .to_string(),
        now,
    )
    .map_err(from_db)
}

/// Promote all `requested` tickets with `request_urgency = 'emergency'` whose 3-minute
/// review window (`emergency_at <= now`) has elapsed to `state = 'emergency'` (D40 / I2-C.4).
/// Tickets in `under_review` are excluded because the escalation timer is paused during evaluation.
/// Returns `(workspace_id, ticket_id, created_by_session_id)` for each escalated ticket.
pub fn escalate_due_emergency_requests(
    conn: &Connection,
    now: i64,
) -> Result<Vec<EscalatedEmergency>, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let due = load_due_emergency_requests(conn, now)?;
        let mut escalated = Vec::with_capacity(due.len());
        for req in due {
            // AUD-D40-03 defense-in-depth: never auto-escalate a `refactor` split whose manifest
            // violates strict sibling/submodule topology or includes `op: "delete"`.
            if let Some(reason) = refactor_topology_violation(&req) {
                block_refactor_auto_escalation(conn, &req, &reason, now)?;
                continue;
            }
            // AUD-D40-07: never auto-escalate a split whose targets are locked by another session.
            if let Some(reason) = foreign_lock_violation(conn, &req)? {
                block_refactor_auto_escalation(conn, &req, &reason, now)?;
                continue;
            }
            promote_due_emergency_request(conn, &req, now)?;
            escalated.push((req.ws, req.tid, req.creator_sid));
        }
        Ok(escalated)
    })();
    commit_or_rollback(conn, result)
}

/// Returns `true` when `ticket_id` was auto-escalated via `ticket.emergency_escalated` and has
/// not subsequently received explicit Lead approval via `ticket.approve_request` (`AUD-D40-03`).
pub fn is_auto_escalated_without_lead_approval(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<bool, TicketError> {
    let latest_action: Option<String> = conn
        .query_row(
            "SELECT action FROM audit_log
             WHERE workspace_id = ?1
               AND target_type = 'ticket'
               AND target_id = ?2
               AND action IN ('ticket.emergency_escalated', 'ticket.approve_request')
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![ws, ticket_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;
    Ok(latest_action.as_deref() == Some("ticket.emergency_escalated"))
}
