//! Human commit parity review persistence backed by existing `tickets`, `ticket_notes`,
//! `ticket_notices`, and `audit_log` tables (zero DB migration, `F44` / `T-44.5`).

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::*;

/// Latest escalated commit parity review request reconstructed from `audit_log`.
#[derive(Debug, Clone)]
pub struct ParityReviewRequestRecord {
    pub audit_id: String,
    pub bundle_sha256: String,
    pub comment: String,
    pub missing: Value,
    pub split_map: Value,
    pub parity_explanations: Value,
    pub escalation_reasons: Value,
    pub reduction_pct: f64,
    pub created_at: i64,
}

/// Active unconsumed one-time human approval bound to a single `bundle_sha256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityHumanApproval {
    pub approval_token: String,
    pub bundle_sha256: String,
    pub approved_by: String,
    pub note: String,
    pub approved_at: i64,
}

/// Latest decision status for a ticket's commit parity review lifecycle.
#[derive(Debug, Clone)]
pub struct ParityReviewDecisionSummary {
    pub status: String,
    pub reviewed_by: Option<String>,
    pub review_note: Option<String>,
    pub reviewed_at: Option<i64>,
    pub approval_token: Option<String>,
}

/// Combined request + decision snapshot exposed to Dashboard Control Plane (`GET /tickets/{id}`).
#[derive(Debug, Clone)]
pub struct ParityReviewSnapshot {
    pub request: ParityReviewRequestRecord,
    pub decision: ParityReviewDecisionSummary,
}

fn parse_request_row(
    audit_id: String,
    meta_raw: &str,
    created_at: i64,
) -> ParityReviewRequestRecord {
    let meta = serde_json::from_str::<Value>(meta_raw).unwrap_or_else(|_| json!({}));
    ParityReviewRequestRecord {
        audit_id,
        bundle_sha256: meta
            .get("bundle_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        comment: meta
            .get("comment")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        missing: meta.get("missing").cloned().unwrap_or_else(|| json!([])),
        split_map: meta.get("split_map").cloned().unwrap_or_else(|| json!([])),
        parity_explanations: meta
            .get("parity_explanations")
            .or_else(|| meta.get("explanations"))
            .cloned()
            .unwrap_or_else(|| json!([])),
        escalation_reasons: meta
            .get("escalation_reasons")
            .cloned()
            .unwrap_or_else(|| json!([])),
        reduction_pct: meta
            .get("reduction_pct")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0),
        created_at,
    }
}

/// Fetch the most recent `commit_parity.review_requested` record for `(ws, ticket_id)`.
pub fn latest_parity_review_request(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Option<ParityReviewRequestRecord>, TicketError> {
    let row: Option<(String, String, i64)> = conn
        .query_row(
            "SELECT id, metadata_json, created_at
             FROM audit_log
             WHERE workspace_id = ?1
               AND target_type = 'ticket'
               AND target_id = ?2
               AND action = 'commit_parity.review_requested'
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![ws, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;
    Ok(row.map(|(id, meta, ts)| parse_request_row(id, &meta, ts)))
}

/// Fetch the combined latest parity review request and its latest decision state for `(ws, ticket_id)`.
pub fn latest_parity_review_snapshot(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Option<ParityReviewSnapshot>, TicketError> {
    let Some(request) = latest_parity_review_request(conn, ws, ticket_id)? else {
        return Ok(None);
    };
    let latest_ev: Option<(String, Option<String>, String, i64)> = conn
        .query_row(
            "SELECT action, actor_id, metadata_json, created_at
             FROM audit_log
             WHERE workspace_id = ?1
               AND target_type = 'ticket'
               AND target_id = ?2
               AND action IN (
                   'commit_parity.review_requested',
                   'commit_parity.human_approved',
                   'commit_parity.human_rejected',
                   'commit_parity.human_approval_consumed',
                   'commit_parity.human_approval_invalidated'
               )
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![ws, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;

    let decision = match latest_ev {
        Some((action, actor_id, meta_raw, ts)) => {
            let meta = serde_json::from_str::<Value>(&meta_raw).unwrap_or_else(|_| json!({}));
            let status = match action.as_str() {
                "commit_parity.human_approved" => "approved",
                "commit_parity.human_rejected" => "rejected",
                "commit_parity.human_approval_consumed" => "consumed",
                "commit_parity.human_approval_invalidated" => "invalidated",
                _ => "pending",
            };
            ParityReviewDecisionSummary {
                status: status.to_string(),
                reviewed_by: if status == "pending" {
                    None
                } else {
                    meta.get("operator")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .or(actor_id)
                },
                review_note: if status == "pending" {
                    None
                } else {
                    meta.get("note").and_then(|v| v.as_str()).map(String::from)
                },
                reviewed_at: if status == "pending" { None } else { Some(ts) },
                approval_token: meta
                    .get("approval_token")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            }
        }
        None => ParityReviewDecisionSummary {
            status: "pending".to_string(),
            reviewed_by: None,
            review_note: None,
            reviewed_at: None,
            approval_token: None,
        },
    };
    Ok(Some(ParityReviewSnapshot { request, decision }))
}

/// Return the active unconsumed one-time human approval for `(ws, ticket_id)` if and only if
/// the latest parity-review lifecycle event in `audit_log` is `commit_parity.human_approved`.
pub fn active_parity_human_approval(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Option<ParityHumanApproval>, TicketError> {
    let latest: Option<(String, Option<String>, String, i64)> = conn
        .query_row(
            "SELECT action, actor_id, metadata_json, created_at
             FROM audit_log
             WHERE workspace_id = ?1
               AND target_type = 'ticket'
               AND target_id = ?2
               AND action IN (
                   'commit_parity.review_requested',
                   'commit_parity.human_approved',
                   'commit_parity.human_rejected',
                   'commit_parity.human_approval_consumed',
                   'commit_parity.human_approval_invalidated'
               )
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![ws, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?;

    let Some((action, actor_id, meta_raw, ts)) = latest else {
        return Ok(None);
    };
    if action != "commit_parity.human_approved" {
        return Ok(None);
    }
    let meta = serde_json::from_str::<Value>(&meta_raw).unwrap_or_else(|_| json!({}));
    let bundle_sha256 = meta
        .get("bundle_sha256")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let approval_token = meta
        .get("approval_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let (Some(bundle_sha256), Some(approval_token)) = (bundle_sha256, approval_token) else {
        return Ok(None);
    };
    let approved_by = meta
        .get("operator")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or(actor_id)
        .unwrap_or_else(|| "operator".to_string());
    let note = meta
        .get("note")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    Ok(Some(ParityHumanApproval {
        approval_token,
        bundle_sha256,
        approved_by,
        note,
        approved_at: ts,
    }))
}

/// Approve a frozen commit parity review (`pending -> claimed`), bind a one-time approval token
/// to `bundle_sha256`, record `commit_parity.human_approved`, and queue a piggyback notice for AI.
#[allow(clippy::too_many_arguments)]
pub fn approve_ticket_parity_review(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    operator: &str,
    bundle_sha256: &str,
    note: &str,
    now: i64,
) -> Result<(Ticket, String, String, String), TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if !is_pending_parity_review(&t.state, &t.pending_reason) {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: TicketState::Claimed.as_str().to_string(),
            });
        }
        acquire_manifest_locks(conn, ws, ticket_id, &t.files_json)?;
        conn.execute(
            "UPDATE tickets
             SET state = 'claimed',
                 pending_reason = '',
                 claim_expires_at = ?1,
                 claim_hold_at = NULL,
                 claim_paused_at = NULL,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![
                now.saturating_add(MAX_VIRTUAL_SESSION_TTL_MS),
                now,
                ws,
                ticket_id
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;

        let approval_token = new_id("cpa");
        let clean_note = note.trim();
        let meta = json!({
            "approval_token": approval_token,
            "bundle_sha256": bundle_sha256,
            "operator": operator,
            "note": clean_note,
        })
        .to_string();
        audit(
            conn,
            "user",
            Some(operator),
            "commit_parity.human_approved",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &meta,
            now,
        )?;

        let ai_msg = if clean_note.is_empty() {
            format!(
                "[Commit Parity Approved] Operator '{operator}' approved bundle {bundle_sha256}. Re-run buffer.commit without modifying buffers."
            )
        } else {
            format!(
                "[Commit Parity Approved] Operator '{operator}' approved bundle {bundle_sha256}: {clean_note}. Re-run buffer.commit without modifying buffers."
            )
        };
        let (saved_note, notice_id) = add_ticket_note(
            conn,
            ws,
            ticket_id,
            operator,
            NoteCategory::EarlyAction,
            &ai_msg,
            now,
        )?;
        let updated = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        Ok((updated, approval_token, saved_note.id, notice_id))
    })();
    commit_or_rollback(conn, result)
}

/// Reject a frozen commit parity review (`pending -> claimed`), record `commit_parity.human_rejected`,
/// and send an unacked operator note + piggyback notice so the AI adjusts its edits.
#[allow(clippy::too_many_arguments)]
pub fn reject_ticket_parity_review(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    operator: &str,
    bundle_sha256: &str,
    note: &str,
    now: i64,
) -> Result<(Ticket, String, String), TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if !is_pending_parity_review(&t.state, &t.pending_reason) {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: TicketState::Claimed.as_str().to_string(),
            });
        }
        acquire_manifest_locks(conn, ws, ticket_id, &t.files_json)?;
        conn.execute(
            "UPDATE tickets
             SET state = 'claimed',
                 pending_reason = '',
                 claim_expires_at = ?1,
                 claim_hold_at = NULL,
                 claim_paused_at = NULL,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![
                now.saturating_add(MAX_VIRTUAL_SESSION_TTL_MS),
                now,
                ws,
                ticket_id
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;

        let clean_note = note.trim();
        let meta = json!({
            "bundle_sha256": bundle_sha256,
            "operator": operator,
            "note": clean_note,
        })
        .to_string();
        audit(
            conn,
            "user",
            Some(operator),
            "commit_parity.human_rejected",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &meta,
            now,
        )?;

        let ai_msg = format!(
            "[Commit Parity Rejected] Operator '{operator}' rejected commit review: {clean_note}"
        );
        let (saved_note, notice_id) = add_ticket_note(
            conn,
            ws,
            ticket_id,
            operator,
            NoteCategory::EarlyAction,
            &ai_msg,
            now,
        )?;
        let updated = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        Ok((updated, saved_note.id, notice_id))
    })();
    commit_or_rollback(conn, result)
}

/// Mark a one-time human parity approval token as consumed after atomic disk publish succeeds.
#[allow(clippy::too_many_arguments)]
pub fn record_parity_approval_consumed(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    approval_token: &str,
    bundle_sha256: &str,
    approved_by: &str,
    now: i64,
) -> Result<(), TicketError> {
    let meta = json!({
        "approval_token": approval_token,
        "bundle_sha256": bundle_sha256,
        "operator": approved_by,
    })
    .to_string();
    audit(
        conn,
        "system",
        Some(agent_id),
        "commit_parity.human_approval_consumed",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &meta,
        now,
    )?;
    Ok(())
}

/// Void a one-time human parity approval token immediately when the staged buffer hash changed.
#[allow(clippy::too_many_arguments)]
pub fn record_parity_approval_invalidated(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    approval_token: &str,
    approved_bundle_sha256: &str,
    actual_bundle_sha256: &str,
    now: i64,
) -> Result<(), TicketError> {
    let meta = json!({
        "approval_token": approval_token,
        "approved_bundle_sha256": approved_bundle_sha256,
        "actual_bundle_sha256": actual_bundle_sha256,
        "reason": "buffer_modified_after_human_approval",
    })
    .to_string();
    audit(
        conn,
        "system",
        Some(agent_id),
        "commit_parity.human_approval_invalidated",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &meta,
        now,
    )?;
    Ok(())
}
