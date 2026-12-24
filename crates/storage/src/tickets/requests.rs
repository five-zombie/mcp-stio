//! Worker bugfix/refactor requests, Lead approval/rejection, ownership release, and
//! emergency escalation (`F22`, `D40`, `FR-18.10`).

use super::refactor_split::find_foreign_target_lock;
use super::*;

/// Parameters for creating a worker `bugfix` or `refactor` request (`ticket.request`, D40, FR-18.10).
pub struct TicketRequestInput<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub ticket_type: TicketCategory,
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

/// Count active emergency requests/tickets (`requested`/`under_review` with `emergency` urgency OR `emergency`)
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
               AND ((state IN ('requested','under_review') AND request_urgency = 'emergency') OR state = 'emergency')",
            params![ws, creator_session_id],
            |r| r.get(0),
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

/// Count active emergency `refactor` requests/tickets owned by `creator_session_id` in `ws`
/// (`AUD-D40-08` / `T-D40.9`, max `MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION = 2`).
pub fn count_active_emergency_refactor_for_session(
    conn: &Connection,
    ws: &str,
    creator_session_id: &str,
) -> Result<u32, TicketError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tickets
             WHERE workspace_id = ?1
               AND created_by_session_id = ?2
               AND ticket_type = 'refactor'
               AND ((state IN ('requested','under_review') AND request_urgency = 'emergency') OR state = 'emergency')",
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
    // AUD-D40-08: prevent overlapping active `bugfix` and `refactor` tickets on the same target.
    let mut stmt = conn
        .prepare(
            "SELECT id, state, files_json FROM tickets
             WHERE workspace_id = ?1
               AND ticket_type IN ('bugfix','refactor')
               AND (?2 IS NULL OR id <> ?2)
               AND state IN ('requested','under_review','emergency','open','claimed','in_progress')",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let active_tickets: Vec<(String, String, String)> = stmt
        .query_map(params![ws, exclude_ticket_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| from_db(db_err(e)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))?;
    for (eid, estate, efiles) in active_tickets {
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

/// Create a worker `bugfix` or `refactor` request (`state = 'requested'`, D40, FR-18.10).
/// - Deduplicates against any active `bugfix` or `refactor` ticket targeting the same `(path, symbol)`.
/// - Enforces sibling/submodule topology and forbids `delete` for `emergency` `refactor` requests.
/// - Downgrades `emergency` refactor requests to `normal` when another session holds a lock on a target (`AUD-D40-07`).
/// - Enforces max 5 active `emergency` tickets per `created_by_session_id` (and max 2 emergency `refactor`); `normal` is unlimited.
/// - Sets `emergency_at = now + 180_000` (3 minutes) for effective `urgency = emergency`, else `NULL`.
pub fn create_ticket_request(
    conn: &Connection,
    ws: &str,
    input: &TicketRequestInput<'_>,
    now: i64,
) -> Result<Ticket, TicketError> {
    if !matches!(
        input.ticket_type,
        TicketCategory::Bugfix | TicketCategory::Refactor
    ) {
        return Err(TicketError::InvalidRequest(
            "ticket.request is restricted to ticket_type 'bugfix' or 'refactor'".into(),
        ));
    }
    let req_targets = parse_ticket_files_strict(input.files_json)?;
    if input.ticket_type == TicketCategory::Refactor {
        // AUD-D40-07: split source files must be locked at file level.
        validate_split_source_file_locks(&req_targets)
            .map_err(|e| TicketError::InvalidRequest(e.to_string()))?;
        if input.urgency == RequestUrgency::Emergency {
            validate_emergency_refactor_topology(&req_targets)
                .map_err(|e| TicketError::InvalidRequest(e.to_string()))?;
        }
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        // 1. AUD-D40-05: lock refactor split depth to 1 (forbid nested splits) before overlap checks.
        if input.ticket_type == TicketCategory::Refactor
            && let Some(btid) = input.blocked_ticket_id
        {
            let bt = get_ticket(conn, ws, btid)?.ok_or_else(|| {
                TicketError::InvalidRequest(format!(
                    "blocked_ticket_id '{btid}' not found in workspace"
                ))
            })?;
            if bt.ticket_type.as_deref() == Some("refactor") || bt.blocked_ticket_id.is_some() {
                return Err(TicketError::InvalidRequest(format!(
                    "nested refactor split is forbidden: blocked_ticket_id '{btid}' is already a refactor or child split ticket"
                )));
            }
        }

        // 2. Deduplication check against active bugfix/refactor tickets targeting the same (path, symbol).
        ensure_no_overlapping_active_bugfix(conn, ws, None, &req_targets)?;

        // 3. AUD-D40-07 / FR-18.10 #7: if another session already holds a lock on any refactor
        // split target, force-downgrade `emergency` to `normal` before checking emergency quotas.
        let mut effective_urgency = input.urgency;
        let mut downgrade_reason: Option<String> = None;
        if input.ticket_type == TicketCategory::Refactor
            && input.urgency == RequestUrgency::Emergency
            && let Some(lock) =
                find_foreign_target_lock(conn, ws, &req_targets, Some(input.creator_session_id))?
        {
            effective_urgency = RequestUrgency::Normal;
            downgrade_reason = Some(format!(
                "{}; downgraded urgency from emergency to normal",
                lock.format_reason()
            ));
        }

        // 4. Per-session quota for effective `emergency` urgency (5x max; `normal` is unlimited),
        // plus the stricter sub-quota of 2 active emergency `refactor` tickets (`T-D40.9`).
        let emergency_at = if effective_urgency == RequestUrgency::Emergency {
            let active = count_active_emergency_for_session(conn, ws, input.creator_session_id)?;
            if active >= MAX_ACTIVE_EMERGENCY_PER_SESSION {
                return Err(TicketError::EmergencyQuotaExceeded {
                    active,
                    max: MAX_ACTIVE_EMERGENCY_PER_SESSION,
                });
            }
            if input.ticket_type == TicketCategory::Refactor {
                let active_refactors = count_active_emergency_refactor_for_session(
                    conn,
                    ws,
                    input.creator_session_id,
                )?;
                if active_refactors >= MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION {
                    return Err(TicketError::EmergencyRefactorQuotaExceeded {
                        active: active_refactors,
                        max: MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION,
                    });
                }
            }
            Some(now.saturating_add(EMERGENCY_REVIEW_WINDOW_MS))
        } else {
            None
        };

        let id = new_id("t");
        let ticket_type_str = input.ticket_type.as_str();
        conn.execute(
            "INSERT INTO tickets (
                id, workspace_id, plan_id, milestone, title, description, ticket_type,
                state, pending_reason, created_by_session_id, request_urgency, request_reason,
                request_evidence, blocked_ticket_id, emergency_at, files_json, knowledge_refs_json,
                created_at, updated_at
             ) VALUES (
                ?1, ?2, NULL, '', ?3, ?4, ?5,
                'requested', '', ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?14
             )",
            params![
                id,
                ws,
                input.title,
                input.description,
                ticket_type_str,
                input.creator_session_id,
                effective_urgency.as_str(),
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

        let notice_msg = match downgrade_reason {
            Some(ref reason) => format!(
                "{ticket_type_str} request '{}' (urgency={}, {reason}) submitted by session {}: {}",
                input.title,
                effective_urgency.as_str(),
                input.creator_session_id,
                input.reason
            ),
            None => format!(
                "{ticket_type_str} request '{}' (urgency={}) submitted by session {}: {}",
                input.title,
                effective_urgency.as_str(),
                input.creator_session_id,
                input.reason
            ),
        };
        insert_notice(
            conn,
            ws,
            &id,
            input.creator_session_id,
            "",
            NoticeKind::TicketRequested.as_str(),
            &notice_msg,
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
                "ticket_type": ticket_type_str,
                "urgency": effective_urgency.as_str(),
                "requested_urgency": input.urgency.as_str(),
                "downgrade_reason": downgrade_reason,
                "reason": input.reason,
                "blocked_ticket_id": input.blocked_ticket_id,
                "emergency_at": emergency_at,
            })
            .to_string(),
            now,
        )?;
        if let Some(ref reason) = downgrade_reason {
            audit(
                conn,
                "system",
                None,
                "ticket.emergency_downgraded_foreign_lock",
                Some(ws),
                Some("ticket"),
                Some(&id),
                &serde_json::json!({
                    "created_by_session_id": input.creator_session_id,
                    "requested_urgency": input.urgency.as_str(),
                    "effective_urgency": effective_urgency.as_str(),
                    "reason": reason,
                })
                .to_string(),
                now,
            )?;
        }
        get_ticket(conn, ws, &id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator starts evaluating a `requested` ticket -> `under_review` (I2-C.4).
/// Stops the auto-escalation timer by saving remaining `emergency_at` ms and clearing `emergency_at = NULL`.
pub fn start_ticket_request_review(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state == "under_review" {
            return Ok(t);
        }
        if t.state != "requested" {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "under_review".into(),
            });
        }
        let remaining_ms = t.emergency_at.map(|exp| exp.saturating_sub(now).max(0));
        conn.execute(
            "UPDATE tickets
             SET state = 'under_review',
                 emergency_at = NULL,
                 escalation_paused_remaining_ms = ?1,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![remaining_ms, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.review_request",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "state": "under_review",
                "escalation_paused_remaining_ms": remaining_ms,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator returns an `under_review` request back to `requested`,
/// restoring any remaining escalation timer window.
pub fn resume_ticket_request_from_review(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state != "under_review" {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "requested".into(),
            });
        }
        let restored_emergency_at = t
            .escalation_paused_remaining_ms
            .map(|rem| now.saturating_add(rem.max(0)));
        conn.execute(
            "UPDATE tickets
             SET state = 'requested',
                 emergency_at = ?1,
                 escalation_paused_remaining_ms = NULL,
                 updated_at = ?2
             WHERE workspace_id = ?3 AND id = ?4",
            params![restored_emergency_at, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "ticket.review_request_resumed",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "state": "requested",
                "emergency_at": restored_emergency_at,
            })
            .to_string(),
            now,
        )?;
        get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
    })();
    commit_or_rollback(conn, result)
}

/// Lead Planner / Operator approves a `requested`, `under_review`, or `emergency` ticket -> `open` (D40 / I2-C.1).
/// When `open_to_others == true`, clears `created_by_session_id = NULL` and releases ownership/locks.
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
        if !matches!(t.state.as_str(), "requested" | "under_review" | "emergency") {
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
        if open_to_others {
            release_ticket_locks(conn, ws, ticket_id)?;
        }
        let next_files = updated_files_json.unwrap_or(&t.files_json);
        let effective_targets = parse_ticket_files_strict(next_files)?;
        if t.ticket_type.as_deref() == Some("refactor") {
            // AUD-D40-07: Lead-revised split manifests must keep file-level locks on source files.
            validate_split_source_file_locks(&effective_targets)
                .map_err(|e| TicketError::InvalidRequest(e.to_string()))?;
        }
        ensure_no_overlapping_active_bugfix(conn, ws, Some(ticket_id), &effective_targets)?;
        let next_refs = updated_knowledge_refs_json.unwrap_or(&t.knowledge_refs_json);
        conn.execute(
            "UPDATE tickets
             SET state = 'open',
                 created_by_session_id = ?1,
                 owner_agent = CASE WHEN ?2 THEN NULL ELSE owner_agent END,
                 mcp_session_id = CASE WHEN ?2 THEN NULL ELSE mcp_session_id END,
                 claim_expires_at = CASE WHEN ?2 THEN NULL ELSE claim_expires_at END,
                 claim_hold_at = NULL,
                 claim_paused_at = NULL,
                 emergency_at = NULL,
                 escalation_paused_remaining_ms = NULL,
                 files_json = ?3,
                 knowledge_refs_json = ?4,
                 updated_at = ?5
             WHERE workspace_id = ?6 AND id = ?7",
            params![
                next_creator,
                open_to_others,
                next_files,
                next_refs,
                now,
                ws,
                ticket_id
            ],
        )
        .map_err(|e| from_db(db_err(e)))?;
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
            "ticket.approve_request",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            &serde_json::json!({
                "from_state": t.state,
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

/// Lead Planner / Operator rejects a `requested` or `under_review` ticket -> `cancelled` with mandatory `reason` (D40 / I2-C.4).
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
        if !matches!(t.state.as_str(), "requested" | "under_review") {
            return Err(TicketError::InvalidTransition {
                from: t.state,
                to: "cancelled".into(),
            });
        }
        conn.execute(
            "UPDATE tickets
             SET state = 'cancelled', emergency_at = NULL, escalation_paused_remaining_ms = NULL, updated_at = ?1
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
            "requested" | "under_review" | "emergency" | "open" | "claimed"
        ) {
            release_ticket_locks(conn, ws, ticket_id)?;
            conn.execute(
                "UPDATE tickets
                 SET state = 'open',
                     created_by_session_id = NULL,
                     owner_agent = NULL,
                     mcp_session_id = NULL,
                     claim_expires_at = NULL,
                     claim_hold_at = NULL,
                     claim_extended_count = 0,
                     claim_paused_at = NULL,
                     emergency_at = NULL,
                     escalation_paused_remaining_ms = NULL,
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
                     escalation_paused_remaining_ms = NULL,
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
                     escalation_paused_remaining_ms = NULL,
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
