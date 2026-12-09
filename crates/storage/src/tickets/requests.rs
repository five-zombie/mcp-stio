//! Worker bugfix requests, Lead approval/rejection, ownership release, and
//! emergency escalation (`F22`, `D40`).

use super::*;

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

pub(super) fn targets_overlap(a: &[FileTarget], b: &[FileTarget]) -> bool {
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
