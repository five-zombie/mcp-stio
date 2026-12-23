//! Automated emergency request escalation (`F22`, `D40`).

use super::*;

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
                    "ticket '{title}' escalated to emergency after 3-minute lead review timeout; creator session may claim and resolve it immediately"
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
                    "reason": "lead_review_timeout_180s",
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
