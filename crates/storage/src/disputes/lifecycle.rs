//! Dispute lifecycle transactions: open, vote, evaluate, resolve, and disagree-and-commit.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::disputes::{
    BallotSnapshot, DisputePosition, DisputeResolution, DisputeState, MAX_DISPUTE_FIELD_LEN,
    MAX_DISPUTE_TEXT_LEN, TallyDecision, VoterRole, compute_issue_fingerprint, compute_vote_weight,
    evaluate_tally, normalize_evidence_ref_list, validate_text,
};

use super::{
    CastVoteInput, DisputeError, DisputeRecord, DisputeTallyResult, DisputeVoteRecord,
    OpenDisputeInput, commit_or_rollback, compute_session_reputation_multiplier, from_sql,
    get_dispute, is_session_ticket_author, list_dispute_votes, record_dispute_lost_if_applicable,
    unfreeze_ticket_for_dispute, verify_evidence_refs,
};
use crate::db::DbError;
use crate::tickets::{audit, get_ticket, new_id};

/// Open a new dispute after verifying evidence, wave cap, finality, and reopen rules.
/// Freezes ONLY `subject_ticket_id` via `claim_hold_at` + `active_dispute_id` without altering `tickets.state`.
pub fn open_dispute(
    conn: &Connection,
    workspace_id: &str,
    input: &OpenDisputeInput,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<DisputeRecord, DisputeError> {
    let ticket_id = input.subject_ticket_id.trim();
    let opener_sid = input.opened_by_session_id.trim();
    validate_text("subject_ticket_id", ticket_id, false, MAX_DISPUTE_FIELD_LEN)
        .map_err(DisputeError::Validation)?;
    validate_text(
        "opened_by_session_id",
        opener_sid,
        false,
        MAX_DISPUTE_FIELD_LEN,
    )
    .map_err(DisputeError::Validation)?;

    let pos_a = input
        .position_a
        .normalized("position_a", true)
        .map_err(DisputeError::Validation)?;
    if pos_a.evidence_refs.is_empty() {
        return Err(DisputeError::EvidenceRequired(
            "opening a dispute requires at least one verified evidence_ref in position_a".into(),
        ));
    }
    let pos_b = match &input.position_b {
        Some(pb) => pb
            .normalized("position_b", false)
            .map_err(DisputeError::Validation)?,
        None => DisputePosition::default(),
    };

    let issue_fp = match input
        .issue_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_text("issue_fingerprint", raw, false, MAX_DISPUTE_FIELD_LEN)
                .map_err(DisputeError::Validation)?;
            compute_issue_fingerprint(input.scope_kind, raw)
        }
        None => compute_issue_fingerprint(input.scope_kind, &pos_a.summary),
    };

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "open_dispute.begin"))?;
    let res = (|| -> Result<DisputeRecord, DisputeError> {
        let ticket = get_ticket(conn, workspace_id, ticket_id)
            .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
            .ok_or(DisputeError::TicketNotFound)?;

        if let Some(ref existing_did) = ticket.active_dispute_id {
            return Err(DisputeError::AlreadyActiveOnTicket {
                existing_dispute_id: existing_did.clone(),
            });
        }

        let wave_key = match input
            .wave_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(wk) => {
                validate_text("wave_key", wk, false, MAX_DISPUTE_FIELD_LEN)
                    .map_err(DisputeError::Validation)?;
                wk.to_string()
            }
            None => ticket
                .plan_id
                .clone()
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| "default".to_string()),
        };

        // Finality anti-re-dispute check.
        let sql_final = "SELECT id FROM disputes
                         WHERE workspace_id = ?1 AND subject_ticket_id = ?2
                           AND issue_fingerprint = ?3 AND final = 1
                         LIMIT 1";
        if let Some(final_id) = conn
            .query_row(sql_final, params![workspace_id, ticket_id, issue_fp], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| from_sql(e, sql_final))?
        {
            return Err(DisputeError::FinalizedIssue {
                existing_dispute_id: final_id,
                issue_fingerprint: issue_fp,
            });
        }

        // Enforce workspace disputes_per_wave_cap.
        let policy = crate::capability::get_workspace_policy(conn, workspace_id)
            .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
        let sql_wave_cnt =
            "SELECT COUNT(*) FROM disputes WHERE workspace_id = ?1 AND wave_key = ?2";
        let wave_used = conn
            .query_row(sql_wave_cnt, params![workspace_id, wave_key], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| from_sql(e, sql_wave_cnt))?
            .max(0) as u32;
        if wave_used >= policy.disputes_per_wave_cap {
            return Err(DisputeError::WaveCapExceeded {
                wave_key,
                used: wave_used,
                cap: policy.disputes_per_wave_cap,
            });
        }

        // Server-side evidence verification for position_a.
        let ev_a = verify_evidence_refs(
            conn,
            workspace_id,
            ticket_id,
            opener_sid,
            &pos_a.evidence_refs,
        )?;
        if ev_a.verified_refs.is_empty() {
            return Err(DisputeError::EvidenceRequired(format!(
                "none of the submitted position_a evidence_refs could be verified server-side: {}",
                ev_a.unverified_refs.join(", ")
            )));
        }

        // Reopening a prior `disagree_and_commit` dispute (`final = 0`) requires at least one new verified ref.
        let sql_prev_dac = "SELECT position_a_json, position_b_json FROM disputes
                            WHERE workspace_id = ?1 AND subject_ticket_id = ?2
                              AND issue_fingerprint = ?3 AND resolution = 'disagree_and_commit'
                              AND final = 0";
        let mut prev_stmt = conn
            .prepare(sql_prev_dac)
            .map_err(|e| from_sql(e, sql_prev_dac))?;
        let prev_rows = prev_stmt
            .query_map(params![workspace_id, ticket_id, issue_fp], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| from_sql(e, sql_prev_dac))?;
        let mut prior_refs = BTreeSet::new();
        let mut had_prior_dac = false;
        for row in prev_rows {
            had_prior_dac = true;
            let (pa_j, pb_j) = row.map_err(|e| from_sql(e, sql_prev_dac))?;
            if let Ok(pa) = serde_json::from_str::<DisputePosition>(&pa_j) {
                prior_refs.extend(pa.evidence_refs);
            }
            if let Ok(pb) = serde_json::from_str::<DisputePosition>(&pb_j) {
                prior_refs.extend(pb.evidence_refs);
            }
        }
        if had_prior_dac && !ev_a.verified_refs.iter().any(|r| !prior_refs.contains(r)) {
            return Err(DisputeError::ReopenRequiresNewEvidence(
                "reopening a disagree_and_commit dispute requires at least one new verified contradicting evidence_ref".into(),
            ));
        }

        let id = new_id("d");
        let voting_closes_at = now_ms.saturating_add(policy.dispute_voting_window_ms);
        let pos_a_json =
            serde_json::to_string(&pos_a).map_err(|e| DisputeError::Validation(e.to_string()))?;
        let pos_b_json =
            serde_json::to_string(&pos_b).map_err(|e| DisputeError::Validation(e.to_string()))?;

        let sql_ins = "INSERT INTO disputes (
                           id, workspace_id, subject_ticket_id, opened_by_session_id,
                           scope_kind, wave_key, issue_fingerprint, position_a_json, position_b_json,
                           state, resolution, final, voting_closes_at, created_at, resolved_at
                       ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'voting', NULL, 0, ?10, ?11, NULL)";
        conn.execute(
            sql_ins,
            params![
                id,
                workspace_id,
                ticket_id,
                opener_sid,
                input.scope_kind.as_str(),
                wave_key,
                issue_fp,
                pos_a_json,
                pos_b_json,
                voting_closes_at,
                now_ms,
            ],
        )
        .map_err(|e| from_sql(e, sql_ins))?;

        // Freeze ONLY the disputed ticket via claim_hold_at + active_dispute_id (preserving TicketState).
        let sql_hold = "UPDATE tickets
                        SET active_dispute_id = ?1,
                            claim_hold_at = COALESCE(claim_hold_at, ?2),
                            updated_at = ?2
                        WHERE workspace_id = ?3 AND id = ?4";
        conn.execute(sql_hold, params![id, now_ms, workspace_id, ticket_id])
            .map_err(|e| from_sql(e, sql_hold))?;

        audit(
            conn,
            actor_type,
            actor_id,
            "dispute.opened",
            Some(workspace_id),
            Some("dispute"),
            Some(&id),
            &serde_json::json!({
                "subject_ticket_id": ticket_id,
                "opened_by_session_id": opener_sid,
                "scope_kind": input.scope_kind.as_str(),
                "wave_key": wave_key,
                "issue_fingerprint": issue_fp,
                "verified_evidence_count": ev_a.verified_refs.len(),
                "voting_closes_at": voting_closes_at,
                "reopened_after_disagree_and_commit": had_prior_dac,
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;

        get_dispute(conn, workspace_id, &id)?.ok_or(DisputeError::NotFound)
    })();
    commit_or_rollback(conn, res)
}

/// Cast one ballot per session with 100% server-side role, evidence, author exclusion, and F38 weight calculation.
///
/// Votes with empty/unverified evidence or from an excluded ticket author are still recorded
/// with `computed_weight = 0.0` (non-binding). If the voting window has already closed and
/// quorum + supermajority are reached, auto-resolves inside the same transaction.
pub fn cast_vote(
    conn: &Connection,
    workspace_id: &str,
    input: &CastVoteInput,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<(DisputeVoteRecord, DisputeTallyResult), DisputeError> {
    let dispute_id = input.dispute_id.trim();
    let session_key = input.session_key.trim();
    let rationale = input.rationale.trim();
    validate_text("dispute_id", dispute_id, false, MAX_DISPUTE_FIELD_LEN)
        .map_err(DisputeError::Validation)?;
    validate_text("session_key", session_key, false, MAX_DISPUTE_FIELD_LEN)
        .map_err(DisputeError::Validation)?;
    validate_text("rationale", rationale, false, MAX_DISPUTE_TEXT_LEN)
        .map_err(DisputeError::Validation)?;
    let evidence_refs =
        normalize_evidence_ref_list(&input.evidence_refs).map_err(DisputeError::Validation)?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "cast_vote.begin"))?;
    let res = (|| -> Result<(DisputeVoteRecord, DisputeTallyResult), DisputeError> {
        let dispute = get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
        if !dispute.state.accepts_votes() {
            return Err(DisputeError::NotVotable(format!(
                "dispute '{dispute_id}' is in state '{}' and does not accept votes",
                dispute.state.as_str()
            )));
        }

        let is_lead = crate::mcp_sessions::has_ticket_create_delegate(
            conn,
            workspace_id,
            session_key,
            now_ms,
        )
        .map_err(DisputeError::Db)?;
        let voter_role = if is_lead {
            VoterRole::Lead
        } else {
            VoterRole::Worker
        };

        let ev = verify_evidence_refs(
            conn,
            workspace_id,
            &dispute.subject_ticket_id,
            session_key,
            &evidence_refs,
        )?;
        let author_excluded =
            is_session_ticket_author(conn, workspace_id, &dispute.subject_ticket_id, session_key)?;
        let rep_mult =
            compute_session_reputation_multiplier(conn, workspace_id, session_key, now_ms)?;
        let computed_weight = compute_vote_weight(
            voter_role,
            ev.verified_refs.len(),
            author_excluded,
            rep_mult,
        );

        let vote_id = new_id("dv");
        let ev_json = serde_json::to_string(&evidence_refs)
            .map_err(|e| DisputeError::Validation(e.to_string()))?;
        let sql_ins = "INSERT INTO dispute_votes (
                           id, workspace_id, dispute_id, session_key, voter_role, vote,
                           rationale, evidence_refs_json, verified_evidence_count,
                           author_excluded, computed_weight, created_at
                       ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
        if let Err(e) = conn.execute(
            sql_ins,
            params![
                vote_id,
                workspace_id,
                dispute_id,
                session_key,
                voter_role.as_str(),
                input.vote.as_str(),
                rationale,
                ev_json,
                ev.verified_refs.len() as i64,
                i64::from(author_excluded),
                computed_weight,
                now_ms,
            ],
        ) {
            return Err(match e {
                rusqlite::Error::SqliteFailure(ef, _)
                    if ef.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DisputeError::DuplicateVote
                }
                other => from_sql(other, sql_ins),
            });
        }

        if dispute.state == DisputeState::Open {
            let sql_st = "UPDATE disputes SET state = 'voting' WHERE workspace_id = ?1 AND id = ?2";
            conn.execute(sql_st, params![workspace_id, dispute_id])
                .map_err(|e| from_sql(e, sql_st))?;
        }

        audit(
            conn,
            actor_type,
            actor_id,
            "dispute.vote",
            Some(workspace_id),
            Some("dispute"),
            Some(dispute_id),
            &serde_json::json!({
                "vote_id": vote_id,
                "session_key": session_key,
                "voter_role": voter_role.as_str(),
                "vote": input.vote.as_str(),
                "verified_evidence_count": ev.verified_refs.len(),
                "author_excluded": author_excluded,
                "reputation_multiplier": rep_mult,
                "computed_weight": computed_weight,
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;

        let vote_rec = DisputeVoteRecord {
            id: vote_id,
            workspace_id: workspace_id.to_string(),
            dispute_id: dispute_id.to_string(),
            session_key: session_key.to_string(),
            voter_role,
            vote: input.vote,
            rationale: rationale.to_string(),
            evidence_refs,
            verified_evidence_count: ev.verified_refs.len(),
            author_excluded,
            computed_weight,
            created_at: now_ms,
        };

        let tally_res = evaluate_and_apply_inner(conn, workspace_id, dispute_id, now_ms)?;
        Ok((vote_rec, tally_res))
    })();
    commit_or_rollback(conn, res)
}

fn evaluate_and_apply_inner(
    conn: &Connection,
    workspace_id: &str,
    dispute_id: &str,
    now_ms: i64,
) -> Result<DisputeTallyResult, DisputeError> {
    let mut dispute = get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
    let policy = crate::capability::get_workspace_policy(conn, workspace_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    let votes = list_dispute_votes(conn, workspace_id, dispute_id)?;
    let ballots: Vec<BallotSnapshot> = votes.iter().map(DisputeVoteRecord::as_ballot).collect();
    let tally = evaluate_tally(
        &ballots,
        dispute.voting_closes_at,
        policy.dispute_quorum_min_voters,
        now_ms,
    );

    if dispute.state.accepts_votes() {
        match tally.decision {
            TallyDecision::PendingWindow => {}
            TallyDecision::AutoResolve { resolution } => {
                let sql = "UPDATE disputes
                           SET state = 'resolved', resolution = ?1, final = 1, resolved_at = ?2
                           WHERE workspace_id = ?3 AND id = ?4";
                conn.execute(
                    sql,
                    params![resolution.as_str(), now_ms, workspace_id, dispute_id],
                )
                .map_err(|e| from_sql(e, sql))?;
                unfreeze_ticket_for_dispute(
                    conn,
                    workspace_id,
                    &dispute.subject_ticket_id,
                    dispute_id,
                    now_ms,
                )?;
                record_dispute_lost_if_applicable(
                    conn,
                    workspace_id,
                    &dispute,
                    resolution,
                    true,
                    now_ms,
                )?;
                audit(
                    conn,
                    "system",
                    None,
                    "dispute.resolved",
                    Some(workspace_id),
                    Some("dispute"),
                    Some(dispute_id),
                    &serde_json::json!({
                        "mode": "auto_supermajority",
                        "resolution": resolution.as_str(),
                        "final": true,
                        "tally": tally,
                    })
                    .to_string(),
                    now_ms,
                )
                .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
                dispute =
                    get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
            }
            TallyDecision::NeedsEscalation { ref reason } => {
                let sql = "UPDATE disputes
                           SET state = 'escalated', resolution = 'escalated_to_human', final = 0
                           WHERE workspace_id = ?1 AND id = ?2";
                conn.execute(sql, params![workspace_id, dispute_id])
                    .map_err(|e| from_sql(e, sql))?;
                audit(
                    conn,
                    "system",
                    None,
                    "dispute.escalated",
                    Some(workspace_id),
                    Some("dispute"),
                    Some(dispute_id),
                    &serde_json::json!({
                        "reason": reason,
                        "tally": tally,
                    })
                    .to_string(),
                    now_ms,
                )
                .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
                dispute =
                    get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
            }
        }
    }

    Ok(DisputeTallyResult {
        dispute,
        votes,
        tally,
    })
}

/// Evaluate all disputes whose voting window has elapsed and auto-resolve or escalate them.
pub fn evaluate_due_disputes(
    conn: &Connection,
    workspace_id: Option<&str>,
    now_ms: i64,
) -> Result<Vec<DisputeTallyResult>, DisputeError> {
    let sql = "SELECT workspace_id, id FROM disputes
               WHERE state IN ('open','voting')
                 AND voting_closes_at IS NOT NULL
                 AND voting_closes_at <= ?1
                 AND (?2 IS NULL OR workspace_id = ?2)
               ORDER BY voting_closes_at ASC";
    let mut due = Vec::new();
    {
        let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
        let rows = stmt
            .query_map(params![now_ms, workspace_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| from_sql(e, sql))?;
        for row in rows {
            due.push(row.map_err(|e| from_sql(e, sql))?);
        }
    }

    let mut results = Vec::with_capacity(due.len());
    for (ws, did) in due {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| from_sql(e, "evaluate_due_disputes.begin"))?;
        let step = evaluate_and_apply_inner(conn, &ws, &did, now_ms);
        results.push(commit_or_rollback(conn, step)?);
    }
    Ok(results)
}

/// Lead/operator dispute resolution.
///
/// - Calling with `requested_resolution = None` runs server-side tally evaluation (requires closed window).
/// - Calling with `Approve | Reject | Split` on an active `voting` dispute before `voting_closes_at`
///   is rejected (`VotingWindowNotClosed`) so a single lead cannot bypass worker voting; use
///   `disagree_and_commit` for time-sensitive decisions.
/// - Escalated disputes may be finalized (`final = 1`) by a lead/operator.
#[allow(clippy::too_many_arguments)]
pub fn resolve_dispute(
    conn: &Connection,
    workspace_id: &str,
    dispute_id: &str,
    is_lead: bool,
    requested_resolution: Option<DisputeResolution>,
    reason: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<DisputeTallyResult, DisputeError> {
    if !is_lead {
        return Err(DisputeError::NotLead(
            "dispute resolution requires a delegated lead session or operator".into(),
        ));
    }
    if requested_resolution == Some(DisputeResolution::DisagreeAndCommit) {
        return disagree_and_commit(
            conn,
            workspace_id,
            dispute_id,
            true,
            reason,
            actor_type,
            actor_id,
            now_ms,
        );
    }
    validate_text("reason", reason.trim(), true, MAX_DISPUTE_TEXT_LEN)
        .map_err(DisputeError::Validation)?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "resolve_dispute.begin"))?;
    let res = (|| -> Result<DisputeTallyResult, DisputeError> {
        let dispute = get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
        if dispute.state == DisputeState::Resolved {
            return Err(DisputeError::InvalidTransition(format!(
                "dispute '{dispute_id}' is already resolved"
            )));
        }

        let Some(target_res) = requested_resolution else {
            if let Some(closes) = dispute.voting_closes_at
                && dispute.state.accepts_votes()
                && now_ms < closes
            {
                return Err(DisputeError::VotingWindowNotClosed {
                    voting_closes_at: closes,
                });
            }
            return evaluate_and_apply_inner(conn, workspace_id, dispute_id, now_ms);
        };

        if target_res == DisputeResolution::EscalatedToHuman {
            let sql = "UPDATE disputes
                       SET state = 'escalated', resolution = 'escalated_to_human', final = 0
                       WHERE workspace_id = ?1 AND id = ?2";
            conn.execute(sql, params![workspace_id, dispute_id])
                .map_err(|e| from_sql(e, sql))?;
            audit(
                conn,
                actor_type,
                actor_id,
                "dispute.escalated",
                Some(workspace_id),
                Some("dispute"),
                Some(dispute_id),
                &serde_json::json!({ "reason": reason.trim(), "manual": true }).to_string(),
                now_ms,
            )
            .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
            return evaluate_and_apply_inner(conn, workspace_id, dispute_id, now_ms);
        }

        // Prevent unilateral pre-window final override during active voting.
        if dispute.state.accepts_votes()
            && let Some(closes) = dispute.voting_closes_at
            && now_ms < closes
        {
            return Err(DisputeError::VotingWindowNotClosed {
                voting_closes_at: closes,
            });
        }

        let is_final = i64::from(target_res.is_final());
        let sql = "UPDATE disputes
                   SET state = 'resolved', resolution = ?1, final = ?2, resolved_at = ?3
                   WHERE workspace_id = ?4 AND id = ?5";
        conn.execute(
            sql,
            params![
                target_res.as_str(),
                is_final,
                now_ms,
                workspace_id,
                dispute_id
            ],
        )
        .map_err(|e| from_sql(e, sql))?;
        unfreeze_ticket_for_dispute(
            conn,
            workspace_id,
            &dispute.subject_ticket_id,
            dispute_id,
            now_ms,
        )?;
        record_dispute_lost_if_applicable(
            conn,
            workspace_id,
            &dispute,
            target_res,
            target_res.is_final(),
            now_ms,
        )?;
        audit(
            conn,
            actor_type,
            actor_id,
            "dispute.resolved",
            Some(workspace_id),
            Some("dispute"),
            Some(dispute_id),
            &serde_json::json!({
                "mode": "manual",
                "resolution": target_res.as_str(),
                "final": target_res.is_final(),
                "reason": reason.trim(),
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;

        evaluate_and_apply_inner(conn, workspace_id, dispute_id, now_ms)
    })();
    commit_or_rollback(conn, res)
}

/// Time-sensitive lead resolution (`disagree_and_commit`, `final = 0`).
/// Unfreezes the ticket immediately with full audit trail while allowing reopen if new contradicting evidence emerges.
#[allow(clippy::too_many_arguments)]
pub fn disagree_and_commit(
    conn: &Connection,
    workspace_id: &str,
    dispute_id: &str,
    is_lead: bool,
    rationale: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<DisputeTallyResult, DisputeError> {
    if !is_lead {
        return Err(DisputeError::NotLead(
            "disagree_and_commit requires a delegated lead session or operator".into(),
        ));
    }
    let clean_rationale = rationale.trim();
    validate_text("rationale", clean_rationale, false, MAX_DISPUTE_TEXT_LEN)
        .map_err(DisputeError::Validation)?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "disagree_and_commit.begin"))?;
    let res = (|| -> Result<DisputeTallyResult, DisputeError> {
        let dispute = get_dispute(conn, workspace_id, dispute_id)?.ok_or(DisputeError::NotFound)?;
        if dispute.state == DisputeState::Resolved {
            return Err(DisputeError::InvalidTransition(format!(
                "dispute '{dispute_id}' is already resolved"
            )));
        }

        let sql = "UPDATE disputes
                   SET state = 'resolved', resolution = 'disagree_and_commit', final = 0, resolved_at = ?1
                   WHERE workspace_id = ?2 AND id = ?3";
        conn.execute(sql, params![now_ms, workspace_id, dispute_id])
            .map_err(|e| from_sql(e, sql))?;
        unfreeze_ticket_for_dispute(
            conn,
            workspace_id,
            &dispute.subject_ticket_id,
            dispute_id,
            now_ms,
        )?;
        audit(
            conn,
            actor_type,
            actor_id,
            "dispute.disagree_and_commit",
            Some(workspace_id),
            Some("dispute"),
            Some(dispute_id),
            &serde_json::json!({
                "subject_ticket_id": dispute.subject_ticket_id,
                "final": false,
                "reopenable_with_new_evidence": true,
                "rationale": clean_rationale,
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;

        evaluate_and_apply_inner(conn, workspace_id, dispute_id, now_ms)
    })();
    commit_or_rollback(conn, res)
}
