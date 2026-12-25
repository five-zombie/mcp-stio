//! Durable governance event projections backed by `audit_log` for SSE catch-up cursors.

use rusqlite::{Connection, OptionalExtension, params};

use super::{DisputeError, from_sql};

/// Durable governance event projection backed by `audit_log` for SSE catch-up cursors (`R5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceEvent {
    pub id: String,
    pub workspace_id: String,
    pub event: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub metadata_json: String,
    pub created_at: i64,
}

fn map_audit_action_to_event(action: &str) -> &'static str {
    match action {
        "ticket.claim_rejected" => "claim.rejected",
        "ticket.emergency_escalated" => "ticket.emergency",
        "commit_parity.review_requested" => "ticket.parity_review_requested",
        "dispute.opened" => "dispute.opened",
        "dispute.escalated" => "dispute.escalated",
        "dispute.resolved" | "dispute.disagree_and_commit" => "dispute.resolved",
        _ => "dispute.updated",
    }
}

/// Look up the most recent durable `audit_log.id` corresponding to a governance SSE event name
/// so live SSE push frames emit the same `Last-Event-ID` cursor used by catch-up replay (`R5`).
pub fn latest_governance_event_id(
    conn: &Connection,
    workspace_id: &str,
    event: &str,
    target_id: Option<&str>,
) -> Result<Option<String>, DisputeError> {
    let actions_sql = match event {
        "claim.rejected" => "('ticket.claim_rejected')",
        "ticket.emergency" => "('ticket.emergency_escalated')",
        "ticket.parity_review_requested" => "('commit_parity.review_requested')",
        "dispute.opened" => "('dispute.opened')",
        "dispute.escalated" => "('dispute.escalated')",
        "dispute.resolved" => "('dispute.resolved','dispute.disagree_and_commit')",
        _ => return Ok(None),
    };
    let clean_target = target_id.map(str::trim).filter(|s| !s.is_empty());
    let sql = format!(
        "SELECT id FROM audit_log
         WHERE workspace_id = ?1
           AND action IN {actions_sql}
           AND (?2 IS NULL OR target_id = ?2)
         ORDER BY created_at DESC, rowid DESC
         LIMIT 1"
    );
    conn.query_row(&sql, params![workspace_id, clean_target], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .map_err(|e| from_sql(e, &sql))
}

/// Lists durable governance events (`claim.rejected`, `ticket.emergency`, `dispute.*`) ordered chronologically
/// for catch-up replay using `since_ts` and/or `last_seen_id` (`R5`).
///
/// When `last_seen_id` resolves to a row in `audit_log`, events strictly after that row's
/// `(created_at, id)` pair are returned so same-millisecond events are neither skipped nor duplicated.
pub fn list_governance_events(
    conn: &Connection,
    workspace_id: Option<&str>,
    since_ts: Option<i64>,
    last_seen_id: Option<&str>,
    limit: usize,
) -> Result<Vec<GovernanceEvent>, DisputeError> {
    let bounded = limit.clamp(1, 200) as i64;
    let clean_cursor = last_seen_id.map(str::trim).filter(|s| !s.is_empty());

    let anchor = if let Some(cid) = clean_cursor {
        let sql_anchor = "SELECT created_at, id FROM audit_log WHERE id = ?1 LIMIT 1";
        conn.query_row(sql_anchor, params![cid], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .optional()
        .map_err(|e| from_sql(e, sql_anchor))?
    } else {
        None
    };

    let mut out = Vec::new();
    let base_actions = "('ticket.claim_rejected','ticket.emergency_escalated','commit_parity.review_requested','dispute.opened','dispute.resolved','dispute.escalated','dispute.disagree_and_commit')";
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<GovernanceEvent> {
        let action: String = r.get(2)?;
        Ok(GovernanceEvent {
            id: r.get(0)?,
            workspace_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            event: map_audit_action_to_event(&action).to_string(),
            action,
            target_type: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            target_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            metadata_json: r.get(5)?,
            created_at: r.get(6)?,
        })
    };

    if let Some((anchor_ts, anchor_id)) = anchor {
        let sql = format!(
            "SELECT id, workspace_id, action, target_type, target_id, metadata_json, created_at
             FROM audit_log
             WHERE action IN {base_actions}
               AND (?1 IS NULL OR workspace_id = ?1)
               AND (created_at > ?2 OR (created_at = ?2 AND id > ?3))
             ORDER BY created_at ASC, id ASC
             LIMIT ?4"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| from_sql(e, &sql))?;
        let rows = stmt
            .query_map(
                params![workspace_id, anchor_ts, anchor_id, bounded],
                map_row,
            )
            .map_err(|e| from_sql(e, &sql))?;
        for item in rows {
            out.push(item.map_err(|e| from_sql(e, &sql))?);
        }
    } else {
        let sql = format!(
            "SELECT id, workspace_id, action, target_type, target_id, metadata_json, created_at
             FROM audit_log
             WHERE action IN {base_actions}
               AND (?1 IS NULL OR workspace_id = ?1)
               AND (?2 IS NULL OR created_at >= ?2)
             ORDER BY created_at ASC, id ASC
             LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| from_sql(e, &sql))?;
        let rows = stmt
            .query_map(params![workspace_id, since_ts, bounded], map_row)
            .map_err(|e| from_sql(e, &sql))?;
        for item in rows {
            out.push(item.map_err(|e| from_sql(e, &sql))?);
        }
    }
    Ok(out)
}
