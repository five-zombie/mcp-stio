//! SQLite store and server-side governance engine for F39 disputes (`migrations/0075_disputes.sql`, `0076_dispute_votes.sql`).
//!
//! All queries are strictly scoped by `workspace_id` (`D21`). Evidence verification, author
//! exclusion, voter role (`lead` vs `worker`), F38 reputation weight multipliers, quorum,
//! `>= 2/3` supermajority auto-resolution, finality, and `disputes_per_wave_cap` are enforced
//! exclusively server-side inside SQLite transactions.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::disputes::{
    BallotSnapshot, DisputePosition, DisputeResolution, DisputeScopeKind, DisputeState,
    DisputeTally, MAX_DISPUTE_FIELD_LEN, MAX_DISPUTE_TEXT_LEN, ParsedEvidenceRef, TallyDecision,
    VoteChoice, VoterRole, compute_issue_fingerprint, compute_vote_weight, evaluate_tally,
    normalize_evidence_ref_list, parse_evidence_ref, validate_text,
};
use mcp_studio_core::reputation::{
    ReputationOutcome, compute_effective_reputation, lookup_reputation,
};

use crate::db::{DbError, map_sql_err, rollback_tx};
use crate::tickets::{audit, get_ticket, new_id};

/// Typed errors for dispute governance operations.
#[derive(Debug)]
pub enum DisputeError {
    Db(DbError),
    Validation(String),
    NotFound,
    TicketNotFound,
    EvidenceRequired(String),
    WaveCapExceeded {
        wave_key: String,
        used: u32,
        cap: u32,
    },
    FinalizedIssue {
        existing_dispute_id: String,
        issue_fingerprint: String,
    },
    AlreadyActiveOnTicket {
        existing_dispute_id: String,
    },
    NotVotable(String),
    DuplicateVote,
    VotingWindowNotClosed {
        voting_closes_at: i64,
    },
    NotLead(String),
    InvalidTransition(String),
    ReopenRequiresNewEvidence(String),
}

impl std::fmt::Display for DisputeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "{e}"),
            Self::Validation(msg) => write!(f, "{msg}"),
            Self::NotFound => write!(f, "dispute not found"),
            Self::TicketNotFound => write!(f, "subject ticket not found"),
            Self::EvidenceRequired(msg) => write!(f, "{msg}"),
            Self::WaveCapExceeded {
                wave_key,
                used,
                cap,
            } => write!(
                f,
                "disputes_per_wave_cap exceeded for wave '{wave_key}' ({used}/{cap})"
            ),
            Self::FinalizedIssue {
                existing_dispute_id,
                issue_fingerprint,
            } => write!(
                f,
                "issue '{issue_fingerprint}' is already finalized by dispute '{existing_dispute_id}'"
            ),
            Self::AlreadyActiveOnTicket {
                existing_dispute_id,
            } => write!(
                f,
                "ticket already has active dispute '{existing_dispute_id}'"
            ),
            Self::NotVotable(msg) => write!(f, "{msg}"),
            Self::DuplicateVote => write!(f, "session has already voted on this dispute"),
            Self::VotingWindowNotClosed { voting_closes_at } => write!(
                f,
                "voting window has not closed yet (closes at {voting_closes_at})"
            ),
            Self::NotLead(msg) => write!(f, "{msg}"),
            Self::InvalidTransition(msg) => write!(f, "{msg}"),
            Self::ReopenRequiresNewEvidence(msg) => write!(f, "{msg}"),
        }
    }
}

fn from_sql(e: rusqlite::Error, ctx: &str) -> DisputeError {
    DisputeError::Db(map_sql_err(e, ctx))
}

/// Persisted dispute record (`disputes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeRecord {
    pub id: String,
    pub workspace_id: String,
    pub subject_ticket_id: String,
    pub opened_by_session_id: String,
    pub scope_kind: DisputeScopeKind,
    pub wave_key: String,
    pub issue_fingerprint: String,
    pub position_a: DisputePosition,
    pub position_b: DisputePosition,
    pub state: DisputeState,
    pub resolution: Option<DisputeResolution>,
    pub final_flag: bool,
    pub voting_closes_at: Option<i64>,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

/// Persisted ballot record (`dispute_votes`).
#[derive(Debug, Clone, PartialEq)]
pub struct DisputeVoteRecord {
    pub id: String,
    pub workspace_id: String,
    pub dispute_id: String,
    pub session_key: String,
    pub voter_role: VoterRole,
    pub vote: VoteChoice,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
    pub verified_evidence_count: usize,
    pub author_excluded: bool,
    pub computed_weight: f64,
    pub created_at: i64,
}

impl DisputeVoteRecord {
    pub fn as_ballot(&self) -> BallotSnapshot {
        BallotSnapshot {
            session_key: self.session_key.clone(),
            voter_role: self.voter_role,
            vote: self.vote,
            verified_evidence_count: self.verified_evidence_count,
            author_excluded: self.author_excluded,
            computed_weight: self.computed_weight,
        }
    }
}

/// Input parameters for opening a dispute.
#[derive(Debug, Clone)]
pub struct OpenDisputeInput {
    pub subject_ticket_id: String,
    pub opened_by_session_id: String,
    pub scope_kind: DisputeScopeKind,
    pub wave_key: Option<String>,
    pub issue_fingerprint: Option<String>,
    pub position_a: DisputePosition,
    pub position_b: Option<DisputePosition>,
}

/// Input parameters for casting a dispute ballot.
#[derive(Debug, Clone)]
pub struct CastVoteInput {
    pub dispute_id: String,
    pub session_key: String,
    pub vote: VoteChoice,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
}

/// Outcome returned when casting a vote or evaluating resolution.
#[derive(Debug, Clone)]
pub struct DisputeTallyResult {
    pub dispute: DisputeRecord,
    pub votes: Vec<DisputeVoteRecord>,
    pub tally: DisputeTally,
}

/// Verification summary for a submitted `evidence_refs` list.
#[derive(Debug, Clone, Default)]
pub struct EvidenceVerification {
    pub verified_refs: Vec<String>,
    pub unverified_refs: Vec<String>,
}

fn commit_or_rollback<T>(
    conn: &Connection,
    result: Result<T, DisputeError>,
) -> Result<T, DisputeError> {
    match result {
        Ok(v) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| from_sql(e, "disputes.commit"))?;
            Ok(v)
        }
        Err(e) => {
            rollback_tx(conn);
            Err(e)
        }
    }
}

fn row_to_dispute(r: &rusqlite::Row<'_>) -> rusqlite::Result<DisputeRecord> {
    let scope_s: String = r.get(4)?;
    let pos_a_j: String = r.get(7)?;
    let pos_b_j: String = r.get(8)?;
    let state_s: String = r.get(9)?;
    let res_s: Option<String> = r.get(10)?;
    Ok(DisputeRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        subject_ticket_id: r.get(2)?,
        opened_by_session_id: r.get(3)?,
        scope_kind: DisputeScopeKind::parse(&scope_s).unwrap_or(DisputeScopeKind::ReviewDecision),
        wave_key: r.get(5)?,
        issue_fingerprint: r.get(6)?,
        position_a: serde_json::from_str(&pos_a_j).unwrap_or_default(),
        position_b: serde_json::from_str(&pos_b_j).unwrap_or_default(),
        state: DisputeState::parse(&state_s).unwrap_or(DisputeState::Open),
        resolution: res_s
            .as_deref()
            .and_then(|s| DisputeResolution::parse(s).ok()),
        final_flag: r.get::<_, i64>(11)? != 0,
        voting_closes_at: r.get(12)?,
        created_at: r.get(13)?,
        resolved_at: r.get(14)?,
    })
}

fn row_to_vote(r: &rusqlite::Row<'_>) -> rusqlite::Result<DisputeVoteRecord> {
    let role_s: String = r.get(4)?;
    let vote_s: String = r.get(5)?;
    let ev_j: String = r.get(7)?;
    Ok(DisputeVoteRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        dispute_id: r.get(2)?,
        session_key: r.get(3)?,
        voter_role: VoterRole::parse(&role_s).unwrap_or(VoterRole::Worker),
        vote: VoteChoice::parse(&vote_s).unwrap_or(VoteChoice::Down),
        rationale: r.get(6)?,
        evidence_refs: serde_json::from_str(&ev_j).unwrap_or_default(),
        verified_evidence_count: r.get::<_, i64>(8)?.max(0) as usize,
        author_excluded: r.get::<_, i64>(9)? != 0,
        computed_weight: r.get::<_, f64>(10)?.max(0.0),
        created_at: r.get(11)?,
    })
}

/// Fetch one dispute scoped to `workspace_id`.
pub fn get_dispute(
    conn: &Connection,
    workspace_id: &str,
    dispute_id: &str,
) -> Result<Option<DisputeRecord>, DisputeError> {
    let sql = "SELECT id, workspace_id, subject_ticket_id, opened_by_session_id,
                      scope_kind, wave_key, issue_fingerprint, position_a_json, position_b_json,
                      state, resolution, final, voting_closes_at, created_at, resolved_at
               FROM disputes
               WHERE workspace_id = ?1 AND id = ?2";
    conn.query_row(sql, params![workspace_id, dispute_id], row_to_dispute)
        .optional()
        .map_err(|e| from_sql(e, sql))
}

/// List disputes scoped to `workspace_id` with optional `state`, `subject_ticket_id`, and `since_ts` catch-up filters.
pub fn list_disputes(
    conn: &Connection,
    workspace_id: &str,
    state: Option<DisputeState>,
    subject_ticket_id: Option<&str>,
    since_ts: Option<i64>,
    limit: usize,
) -> Result<Vec<DisputeRecord>, DisputeError> {
    let bounded = limit.clamp(1, 200) as i64;
    let state_s = state.map(DisputeState::as_str);
    let sql = "SELECT id, workspace_id, subject_ticket_id, opened_by_session_id,
                      scope_kind, wave_key, issue_fingerprint, position_a_json, position_b_json,
                      state, resolution, final, voting_closes_at, created_at, resolved_at
               FROM disputes
               WHERE workspace_id = ?1
                 AND (?2 IS NULL OR state = ?2)
                 AND (?3 IS NULL OR subject_ticket_id = ?3)
                 AND (?4 IS NULL OR created_at >= ?4)
               ORDER BY created_at DESC, id DESC
               LIMIT ?5";
    let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
    let rows = stmt
        .query_map(
            params![workspace_id, state_s, subject_ticket_id, since_ts, bounded],
            row_to_dispute,
        )
        .map_err(|e| from_sql(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| from_sql(e, sql))?);
    }
    Ok(out)
}

/// List all ballots cast for `(workspace_id, dispute_id)` ordered chronologically.
pub fn list_dispute_votes(
    conn: &Connection,
    workspace_id: &str,
    dispute_id: &str,
) -> Result<Vec<DisputeVoteRecord>, DisputeError> {
    let sql = "SELECT id, workspace_id, dispute_id, session_key, voter_role, vote,
                      rationale, evidence_refs_json, verified_evidence_count,
                      author_excluded, computed_weight, created_at
               FROM dispute_votes
               WHERE workspace_id = ?1 AND dispute_id = ?2
               ORDER BY created_at ASC, id ASC";
    let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
    let rows = stmt
        .query_map(params![workspace_id, dispute_id], row_to_vote)
        .map_err(|e| from_sql(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| from_sql(e, sql))?);
    }
    Ok(out)
}

const MAX_SPEC_SCAN_BYTES: usize = 8 * 1024 * 1024;

fn verify_spec_line_on_disk(
    conn: &Connection,
    workspace_id: &str,
    rel_path: &str,
    line: u64,
) -> Result<bool, DisputeError> {
    if line == 0 {
        return Ok(false);
    }
    let Some(ws) = crate::workspaces::get(conn, workspace_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(false);
    };
    let proj_dir = ws.project_dir.trim();
    if proj_dir.is_empty() {
        return Ok(false);
    }
    let Ok(resolved) =
        mcp_studio_core::policy::resolve_safe_path(Path::new(proj_dir), rel_path, &[], false, &[])
    else {
        return Ok(false);
    };
    let Ok(file) = std::fs::File::open(&resolved) else {
        return Ok(false);
    };
    let mut reader = BufReader::new(file);
    let mut buf = String::new();
    let mut seen: u64 = 0;
    let mut scanned_bytes: usize = 0;
    loop {
        buf.clear();
        let Ok(n) = reader.read_line(&mut buf) else {
            return Ok(false);
        };
        if n == 0 {
            return Ok(false);
        }
        scanned_bytes = scanned_bytes.saturating_add(n);
        if scanned_bytes > MAX_SPEC_SCAN_BYTES {
            return Ok(false);
        }
        seen = seen.saturating_add(1);
        if seen >= line {
            return Ok(true);
        }
    }
}

/// Verify evidence references strictly server-side against `workspace_id` records.
///
/// - `knowledge:<path>` -> `session_knowledge_reads` for `(workspace_id, session_key, path)`
/// - `spec:<path>:<line>` -> `session_knowledge_reads` AND `1 <= line <= file line count` on disk
/// - `verification:<alias_or_id>` -> `ticket_command_verifications` for `(workspace_id, subject_ticket_id)`
/// - `provenance:<id>` -> `edit_provenance` for `(workspace_id, subject_ticket_id, id)`
pub fn verify_evidence_refs(
    conn: &Connection,
    workspace_id: &str,
    subject_ticket_id: &str,
    session_key: &str,
    refs: &[String],
) -> Result<EvidenceVerification, DisputeError> {
    let mut out = EvidenceVerification::default();
    for raw in refs {
        let Ok(parsed) = parse_evidence_ref(raw) else {
            out.unverified_refs.push(raw.clone());
            continue;
        };
        let ok = match parsed {
            ParsedEvidenceRef::KnowledgeRead { path } => {
                let sql = "SELECT 1 FROM session_knowledge_reads
                           WHERE workspace_id = ?1 AND session_key = ?2 AND path = ?3 LIMIT 1";
                conn.query_row(sql, params![workspace_id, session_key, path], |_| Ok(1i64))
                    .optional()
                    .map_err(|e| from_sql(e, sql))?
                    .is_some()
            }
            ParsedEvidenceRef::SpecLine { path, line } => {
                let sql = "SELECT 1 FROM session_knowledge_reads
                           WHERE workspace_id = ?1 AND session_key = ?2 AND path = ?3 LIMIT 1";
                let read_ok = conn
                    .query_row(sql, params![workspace_id, session_key, path], |_| Ok(1i64))
                    .optional()
                    .map_err(|e| from_sql(e, sql))?
                    .is_some();
                read_ok && verify_spec_line_on_disk(conn, workspace_id, &path, line)?
            }
            ParsedEvidenceRef::VerificationGate { target } => {
                let sql = "SELECT 1 FROM ticket_command_verifications
                           WHERE workspace_id = ?1 AND ticket_id = ?2
                             AND (alias = ?3 OR command_id = ?3)
                           LIMIT 1";
                conn.query_row(
                    sql,
                    params![workspace_id, subject_ticket_id, target],
                    |_| Ok(1i64),
                )
                .optional()
                .map_err(|e| from_sql(e, sql))?
                .is_some()
            }
            ParsedEvidenceRef::EditProvenance { id } => {
                let sql = "SELECT 1 FROM edit_provenance
                           WHERE workspace_id = ?1 AND ticket_id = ?2 AND id = ?3 LIMIT 1";
                conn.query_row(sql, params![workspace_id, subject_ticket_id, id], |_| {
                    Ok(1i64)
                })
                .optional()
                .map_err(|e| from_sql(e, sql))?
                .is_some()
            }
        };
        if ok {
            out.verified_refs.push(raw.clone());
        } else {
            out.unverified_refs.push(raw.clone());
        }
    }
    Ok(out)
}

/// Anti-spoofing author exclusion check across `tickets`, `edit_provenance`, and `audit_log`.
pub fn is_session_ticket_author(
    conn: &Connection,
    workspace_id: &str,
    subject_ticket_id: &str,
    session_key: &str,
) -> Result<bool, DisputeError> {
    let clean_sid = session_key.trim();
    if clean_sid.is_empty() {
        return Ok(false);
    }
    if let Some(t) = get_ticket(conn, workspace_id, subject_ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
        && (t.mcp_session_id.as_deref() == Some(clean_sid)
            || t.created_by_session_id.as_deref() == Some(clean_sid))
    {
        return Ok(true);
    }

    let sql_prov = "SELECT 1 FROM edit_provenance
                    WHERE workspace_id = ?1 AND ticket_id = ?2
                      AND mcp_session_id = ?3
                      AND op IN ('published','deleted')
                    LIMIT 1";
    let in_prov = conn
        .query_row(
            sql_prov,
            params![workspace_id, subject_ticket_id, clean_sid],
            |_| Ok(1i64),
        )
        .optional()
        .map_err(|e| from_sql(e, sql_prov))?
        .is_some();
    if in_prov {
        return Ok(true);
    }

    let sql_audit = "SELECT 1 FROM audit_log
                     WHERE workspace_id = ?1
                       AND target_type = 'ticket'
                       AND target_id = ?2
                       AND action IN ('ticket.claim','ticket.transition')
                       AND CASE WHEN json_valid(metadata_json)
                                THEN json_extract(metadata_json, '$.mcp_session_id')
                                ELSE NULL
                           END = ?3
                     LIMIT 1";
    let in_audit = conn
        .query_row(
            sql_audit,
            params![workspace_id, subject_ticket_id, clean_sid],
            |_| Ok(1i64),
        )
        .optional()
        .map_err(|e| from_sql(e, sql_audit))?
        .is_some();
    Ok(in_audit)
}

fn compute_session_reputation_multiplier(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now_ms: i64,
) -> Result<f64, DisputeError> {
    let cap_policy = crate::capability::get_workspace_policy(conn, workspace_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    let rep_policy = cap_policy.reputation_policy();
    let manifest = crate::capability::get_session_manifest(conn, workspace_id, session_key)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    if manifest.is_empty() {
        return Ok(rep_policy.cold_start_rate.clamp(0.0, 1.0));
    }
    let reps = crate::reputation::list_session_reputations(conn, workspace_id, &manifest)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    let mut best = 0.0_f64;
    for entry in &manifest {
        let rec = lookup_reputation(&reps, entry);
        let eff = compute_effective_reputation(rec, &rep_policy, now_ms);
        if eff.effective_rate > best {
            best = eff.effective_rate;
        }
    }
    Ok(best.clamp(0.0, 1.0))
}

/// Records `ReputationOutcome::DisputeLost` on the subject ticket's attributed model when a
/// final work-quality dispute resolves against the ticket author.
///
/// - External challenger opens (`!opener_is_author`) + finalized `Approve` => author lost.
/// - Ticket author appeals (`opener_is_author`) + finalized `Reject` => author lost.
/// - `Split`, `DisagreeAndCommit` (`final = false`), and `ClaimDecision` never penalize.
fn record_dispute_lost_if_applicable(
    conn: &Connection,
    workspace_id: &str,
    dispute: &DisputeRecord,
    resolution: DisputeResolution,
    is_final: bool,
    now_ms: i64,
) -> Result<(), DisputeError> {
    if !is_final
        || !matches!(
            resolution,
            DisputeResolution::Approve | DisputeResolution::Reject
        )
        || dispute.scope_kind == DisputeScopeKind::ClaimDecision
    {
        return Ok(());
    }
    let opener_is_author = is_session_ticket_author(
        conn,
        workspace_id,
        &dispute.subject_ticket_id,
        &dispute.opened_by_session_id,
    )?;
    let author_lost = (!opener_is_author && resolution == DisputeResolution::Approve)
        || (opener_is_author && resolution == DisputeResolution::Reject);
    if !author_lost {
        return Ok(());
    }
    let Some(ticket) = get_ticket(conn, workspace_id, &dispute.subject_ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(());
    };
    crate::reputation::record_ticket_reputation_outcome(
        conn,
        workspace_id,
        &ticket.id,
        ticket.mcp_session_id.as_deref(),
        ticket.selected_model_key.as_deref(),
        ReputationOutcome::DisputeLost,
        now_ms,
    )
    .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    Ok(())
}

fn unfreeze_ticket_for_dispute(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
    dispute_id: &str,
    now_ms: i64,
) -> Result<(), DisputeError> {
    let Some(t) = get_ticket(conn, workspace_id, ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(());
    };
    if t.active_dispute_id.as_deref() != Some(dispute_id) {
        return Ok(());
    }
    let next_expires = match (t.claim_expires_at, t.claim_hold_at) {
        (Some(exp), Some(held_at)) => {
            let delta = now_ms.saturating_sub(held_at).max(0);
            Some(exp.saturating_add(delta))
        }
        (exp, _) => exp,
    };
    let sql = "UPDATE tickets
               SET active_dispute_id = NULL,
                   claim_hold_at = NULL,
                   claim_expires_at = ?1,
                   updated_at = ?2
               WHERE workspace_id = ?3 AND id = ?4 AND active_dispute_id = ?5";
    conn.execute(
        sql,
        params![next_expires, now_ms, workspace_id, ticket_id, dispute_id],
    )
    .map_err(|e| from_sql(e, sql))?;
    Ok(())
}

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
    let base_actions = "('ticket.claim_rejected','ticket.emergency_escalated','dispute.opened','dispute.resolved','dispute.escalated','dispute.disagree_and_commit')";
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{record_knowledge_read, set_session_manifest, set_workspace_policy};
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::edit_provenance::record_entry_with_session;
    use crate::mcp_sessions::{
        BODY_UUID_SESSION_IDLE_MS, SOURCE_BODY_UUID, set_ticket_create_delegate, upsert_session,
    };
    use crate::reputation::{get_reputation, record_reputation_outcome};
    use crate::tickets::{
        DEFAULT_WORKSPACE, TicketError, create_ticket_with_manifest_and_requirements,
        extend_ticket_claim, get_ticket, janitor_run_with_events, transition,
        try_claim_with_capability,
    };
    use crate::workspaces::{NewWorkspace, create as create_workspace};
    use mcp_studio_core::capability::{
        CostClass, ModelManifestEntry, ModelPrivacy, ReasoningEffort, TicketRequirements,
        WorkspaceCapabilityPolicy,
    };
    use mcp_studio_core::reputation::{ModelReputationKey, ReputationOutcome};
    use mcp_studio_core::tickets::{Actor, TicketState};

    fn setup() -> (std::path::PathBuf, Db, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-disp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("disp.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_797_200_000_000).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db, 1_797_200_000_000)
    }

    fn setup_session(conn: &Connection, ws: &str, sid: &str, is_lead: bool, rep_ok: u64, now: i64) {
        upsert_session(
            conn,
            ws,
            sid,
            SOURCE_BODY_UUID,
            Some(sid),
            "2025-06-18",
            BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        if is_lead {
            set_ticket_create_delegate(conn, ws, sid, true, "user", Some("op"), now)
                .unwrap()
                .unwrap();
        }
        let fam = format!("fam-{sid}");
        set_session_manifest(
            conn,
            ws,
            sid,
            &[ModelManifestEntry {
                model_entry_key: format!("google/{fam}@high"),
                model_name: fam.clone(),
                provider: "google".into(),
                family: fam.clone(),
                version: "1".into(),
                effort: ReasoningEffort::High,
                raw_effort: String::new(),
                context_window: 128_000,
                cost_class: CostClass::Medium,
                privacy: ModelPrivacy::Cloud,
                endpoint_hint: String::new(),
                credential_tag: String::new(),
                verified_on_prem: false,
            }],
            None,
            "oauth",
            Some(sid),
            now,
        )
        .unwrap();
        let key = ModelReputationKey {
            provider: "google".into(),
            family: fam,
            version: "1".into(),
            effort: ReasoningEffort::High,
        };
        for i in 0..rep_ok {
            record_reputation_outcome(conn, ws, &key, ReputationOutcome::Completed, now + i as i64)
                .unwrap();
        }
        record_knowledge_read(conn, ws, sid, ".knowledges/spec.md", "sha-spec", now).unwrap();
    }

    #[test]
    fn open_freezes_only_subject_ticket_enforces_evidence_author_exclusion_and_supermajority() {
        let (dir, db, now) = setup();
        let conn = db.conn();
        std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
        let spec_lines = (1..=14)
            .map(|n| format!("Line {n}: keyring rotation invariant"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(dir.join(".knowledges/spec.md"), spec_lines).unwrap();
        conn.execute(
            "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
            params![dir.to_string_lossy().into_owned(), DEFAULT_WORKSPACE],
        )
        .unwrap();

        set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                dispute_voting_window_ms: 10_000,
                dispute_quorum_min_voters: 3,
                disputes_per_wave_cap: 2,
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        let t_disp = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "Disputed hub_rewrap reorder",
            "",
            None,
            r#"[{"op":"update","path":"secret/hub_rewrap.go"}]"#,
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        let t_sibling = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "Unrelated sibling ticket",
            "",
            None,
            r#"[{"op":"update","path":"src/other.rs"}]"#,
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();

        setup_session(conn, DEFAULT_WORKSPACE, "s-author", false, 5, now);
        setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 0, now); // cold start 0.5 * 2.0 = 1.0
        setup_session(conn, DEFAULT_WORKSPACE, "s-w1", false, 5, now); // 1.0 * 1.0 = 1.0
        setup_session(conn, DEFAULT_WORKSPACE, "s-w2", false, 5, now); // 1.0 * 1.0 = 1.0
        setup_session(conn, DEFAULT_WORKSPACE, "s-w3", false, 5, now); // 1.0 * 1.0 = 1.0
        setup_session(conn, DEFAULT_WORKSPACE, "s-bare", false, 5, now);

        // Author claims t_disp and writes edit_provenance.
        let claimed = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_disp.id,
            "s-author",
            Some("s-author"),
            None,
            now,
            Some(5_000),
        )
        .unwrap()
        .unwrap();
        let prov_id = record_entry_with_session(
            conn,
            DEFAULT_WORKSPACE,
            &t_disp.id,
            "s-author",
            Some("s-author"),
            claimed.selected_model_key.as_deref(),
            "secret/hub_rewrap.go",
            "published",
            "h0",
            "h1",
            "",
            "",
            now + 1,
        )
        .unwrap();

        // Opening without verified evidence must fail.
        let no_ev = open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t_disp.id.clone(),
                opened_by_session_id: "s-w1".into(),
                scope_kind: DisputeScopeKind::TestResult,
                wave_key: Some("wave-1".into()),
                issue_fingerprint: Some("hub-rewrap-order".into()),
                position_a: DisputePosition {
                    summary: "Reorder breaks keyring".into(),
                    rationale: "unverified".into(),
                    evidence_refs: vec!["knowledge:.knowledges/unread.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-w1"),
            now + 2,
        );
        assert!(matches!(no_ev, Err(DisputeError::EvidenceRequired(_))));

        // Open with verified provenance ref -> freezes ONLY t_disp via claim_hold_at + active_dispute_id.
        let disp = open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t_disp.id.clone(),
                opened_by_session_id: "s-w1".into(),
                scope_kind: DisputeScopeKind::TestResult,
                wave_key: Some("wave-1".into()),
                issue_fingerprint: Some("hub-rewrap-order".into()),
                position_a: DisputePosition {
                    summary: "Reorder breaks keyring".into(),
                    rationale: "confirmed in provenance".into(),
                    evidence_refs: vec![format!("provenance:{prov_id}")],
                },
                position_b: Some(DisputePosition {
                    summary: "Reorder is safe".into(),
                    rationale: "passes smoke test".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                }),
            },
            "oauth",
            Some("s-w1"),
            now + 10,
        )
        .unwrap();
        assert_eq!(disp.state, DisputeState::Voting);
        let frozen_t = get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
            .unwrap()
            .unwrap();
        assert_eq!(
            frozen_t.active_dispute_id.as_deref(),
            Some(disp.id.as_str())
        );
        assert_eq!(frozen_t.claim_hold_at, Some(now + 10));

        // Agent cannot transition, extend, or let janitor expire the disputed ticket.
        assert!(matches!(
            transition(
                conn,
                DEFAULT_WORKSPACE,
                &t_disp.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("s-author"),
                "",
                now + 20,
            ),
            Err(TicketError::Frozen(_))
        ));
        assert!(matches!(
            extend_ticket_claim(
                conn,
                DEFAULT_WORKSPACE,
                &t_disp.id,
                "s-author",
                Some("s-author"),
                false,
                60_000,
                now + 20,
            ),
            Err(TicketError::Frozen(_))
        ));
        janitor_run_with_events(conn, now + 9_000).unwrap();
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
                .unwrap()
                .unwrap()
                .state,
            "claimed"
        );

        // Sibling ticket continues flowing normally.
        let sib_claim = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_sibling.id,
            "s-w2",
            Some("s-w2"),
            None,
            now + 20,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sib_claim.ticket.state, "claimed");

        // Lead cannot unilaterally override active voting before window closes.
        assert!(matches!(
            resolve_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &disp.id,
                true,
                Some(DisputeResolution::Reject),
                "override early",
                "oauth",
                Some("s-lead"),
                now + 30,
            ),
            Err(DisputeError::VotingWindowNotClosed { .. })
        ));

        // Author vote is recorded with excluded flag and weight 0.
        let (v_auth, _) = cast_vote(
            conn,
            DEFAULT_WORKSPACE,
            &CastVoteInput {
                dispute_id: disp.id.clone(),
                session_key: "s-author".into(),
                vote: VoteChoice::Down,
                rationale: "I wrote it".into(),
                evidence_refs: vec![format!("provenance:{prov_id}")],
            },
            "oauth",
            Some("s-author"),
            now + 40,
        )
        .unwrap();
        assert!(v_auth.author_excluded);
        assert_eq!(v_auth.computed_weight, 0.0);

        // Duplicate vote rejected.
        assert!(matches!(
            cast_vote(
                conn,
                DEFAULT_WORKSPACE,
                &CastVoteInput {
                    dispute_id: disp.id.clone(),
                    session_key: "s-author".into(),
                    vote: VoteChoice::Up,
                    rationale: "retry".into(),
                    evidence_refs: vec![format!("provenance:{prov_id}")],
                },
                "oauth",
                Some("s-author"),
                now + 41,
            ),
            Err(DisputeError::DuplicateVote)
        ));

        // Bare opinion vote without verified evidence has weight 0.
        let (v_bare, _) = cast_vote(
            conn,
            DEFAULT_WORKSPACE,
            &CastVoteInput {
                dispute_id: disp.id.clone(),
                session_key: "s-bare".into(),
                vote: VoteChoice::Down,
                rationale: "disagree".into(),
                evidence_refs: vec![],
            },
            "oauth",
            Some("s-bare"),
            now + 42,
        )
        .unwrap();
        assert!(!v_bare.author_excluded);
        assert_eq!(v_bare.verified_evidence_count, 0);
        assert_eq!(v_bare.computed_weight, 0.0);

        // Lead votes Down (weight 2.0 * 0.5 = 1.0); 3 proven workers vote Up (3 * 1.0 = 3.0) -> 3/4 = 0.75 >= 2/3.
        let (v_lead, _) = cast_vote(
            conn,
            DEFAULT_WORKSPACE,
            &CastVoteInput {
                dispute_id: disp.id.clone(),
                session_key: "s-lead".into(),
                vote: VoteChoice::Down,
                rationale: "spec says safe".into(),
                evidence_refs: vec!["spec:.knowledges/spec.md:12".into()],
            },
            "oauth",
            Some("s-lead"),
            now + 43,
        )
        .unwrap();
        assert_eq!(v_lead.voter_role, VoterRole::Lead);
        assert!((v_lead.computed_weight - 1.0).abs() < 1e-9);

        for sid in ["s-w1", "s-w2", "s-w3"] {
            cast_vote(
                conn,
                DEFAULT_WORKSPACE,
                &CastVoteInput {
                    dispute_id: disp.id.clone(),
                    session_key: sid.into(),
                    vote: VoteChoice::Up,
                    rationale: "reproduced bug".into(),
                    evidence_refs: vec![format!("provenance:{prov_id}")],
                },
                "oauth",
                Some(sid),
                now + 44,
            )
            .unwrap();
        }

        // After voting window elapses, evaluate_due_disputes auto-resolves as Approve (final=1) & unfreezes ticket.
        let closed = evaluate_due_disputes(conn, Some(DEFAULT_WORKSPACE), now + 10_010).unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].dispute.state, DisputeState::Resolved);
        assert_eq!(
            closed[0].dispute.resolution,
            Some(DisputeResolution::Approve)
        );
        assert!(closed[0].dispute.final_flag);
        assert_eq!(closed[0].tally.distinct_binding_voters, 4);
        assert_eq!(closed[0].tally.excluded_author_votes, 1);
        assert_eq!(closed[0].tally.unverified_evidence_votes, 1);

        let author_rep = get_reputation(
            conn,
            DEFAULT_WORKSPACE,
            &ModelReputationKey {
                provider: "google".into(),
                family: "fam-s-author".into(),
                version: "1".into(),
                effort: ReasoningEffort::High,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(author_rep.tickets_completed, 5);
        assert_eq!(author_rep.disputes_lost, 1);
        assert!((author_rep.acceptance_rate - (5.0 / 6.0)).abs() < 1e-9);

        let unfrozen = get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
            .unwrap()
            .unwrap();
        assert_eq!(unfrozen.active_dispute_id, None);
        assert_eq!(unfrozen.claim_hold_at, None);
        // Lease shifted forward by freeze duration so worker does not immediately expire.
        assert!(unfrozen.claim_expires_at.unwrap() > now + 10_010);

        // Finality prevents re-disputing the same issue fingerprint.
        assert!(matches!(
            open_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &OpenDisputeInput {
                    subject_ticket_id: t_disp.id.clone(),
                    opened_by_session_id: "s-lead".into(),
                    scope_kind: DisputeScopeKind::TestResult,
                    wave_key: Some("wave-1".into()),
                    issue_fingerprint: Some("hub-rewrap-order".into()),
                    position_a: DisputePosition {
                        summary: "Reopen same issue".into(),
                        rationale: "try again".into(),
                        evidence_refs: vec![".knowledges/spec.md".into()],
                    },
                    position_b: None,
                },
                "oauth",
                Some("s-lead"),
                now + 10_020,
            ),
            Err(DisputeError::FinalizedIssue { .. })
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn disagree_and_commit_reopen_wave_cap_escalation_and_d21_isolation() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let ws2 = create_workspace(
            conn,
            &NewWorkspace {
                slug: format!("ws-disp-iso-{}", std::process::id()),
                title: "Isolated Dispute WS2".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-disp-iso".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
        .id;

        set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                dispute_voting_window_ms: 5_000,
                dispute_quorum_min_voters: 3,
                disputes_per_wave_cap: 2,
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        let t1 = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "Spec dispute",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();

        setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 3, now);
        setup_session(conn, DEFAULT_WORKSPACE, "s-worker", false, 3, now);
        record_knowledge_read(
            conn,
            DEFAULT_WORKSPACE,
            "s-worker",
            ".knowledges/spec-v2.md",
            "sha-v2",
            now,
        )
        .unwrap();

        // Open dispute #1 in wave-a.
        let d1 = open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t1.id.clone(),
                opened_by_session_id: "s-worker".into(),
                scope_kind: DisputeScopeKind::SpecCompliance,
                wave_key: Some("wave-a".into()),
                issue_fingerprint: Some("api-mismatch".into()),
                position_a: DisputePosition {
                    summary: "Mismatch vs spec".into(),
                    rationale: "urgent".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-worker"),
            now + 1,
        )
        .unwrap();

        // Worker cannot call disagree_and_commit; lead can, leaving final = 0 and unfreezing ticket.
        assert!(matches!(
            disagree_and_commit(
                conn,
                DEFAULT_WORKSPACE,
                &d1.id,
                false,
                "hurry",
                "oauth",
                Some("s-worker"),
                now + 2,
            ),
            Err(DisputeError::NotLead(_))
        ));
        let dac = disagree_and_commit(
            conn,
            DEFAULT_WORKSPACE,
            &d1.id,
            true,
            "ship now, re-check after trace",
            "oauth",
            Some("s-lead"),
            now + 3,
        )
        .unwrap();
        assert_eq!(
            dac.dispute.resolution,
            Some(DisputeResolution::DisagreeAndCommit)
        );
        assert!(!dac.dispute.final_flag);
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
                .unwrap()
                .unwrap()
                .active_dispute_id,
            None
        );

        // Reopening with identical evidence is rejected.
        assert!(matches!(
            open_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &OpenDisputeInput {
                    subject_ticket_id: t1.id.clone(),
                    opened_by_session_id: "s-worker".into(),
                    scope_kind: DisputeScopeKind::SpecCompliance,
                    wave_key: Some("wave-a".into()),
                    issue_fingerprint: Some("api-mismatch".into()),
                    position_a: DisputePosition {
                        summary: "Mismatch vs spec".into(),
                        rationale: "same evidence".into(),
                        evidence_refs: vec![".knowledges/spec.md".into()],
                    },
                    position_b: None,
                },
                "oauth",
                Some("s-worker"),
                now + 4,
            ),
            Err(DisputeError::ReopenRequiresNewEvidence(_))
        ));

        // Reopening with new verified contradicting evidence succeeds (#2 of 2 in wave-a).
        let d2 = open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t1.id.clone(),
                opened_by_session_id: "s-worker".into(),
                scope_kind: DisputeScopeKind::SpecCompliance,
                wave_key: Some("wave-a".into()),
                issue_fingerprint: Some("api-mismatch".into()),
                position_a: DisputePosition {
                    summary: "Mismatch confirmed in spec v2".into(),
                    rationale: "new contradicting evidence".into(),
                    evidence_refs: vec![".knowledges/spec-v2.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-worker"),
            now + 5,
        )
        .unwrap();

        // No quorum after voting window -> escalated_to_human (final=0, ticket stays frozen).
        let esc = evaluate_due_disputes(conn, Some(DEFAULT_WORKSPACE), now + 6_000).unwrap();
        assert_eq!(esc[0].dispute.state, DisputeState::Escalated);
        assert_eq!(
            esc[0].dispute.resolution,
            Some(DisputeResolution::EscalatedToHuman)
        );
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
                .unwrap()
                .unwrap()
                .active_dispute_id
                .as_deref(),
            Some(d2.id.as_str())
        );

        // Lead/human resolves escalated dispute with Split -> final = 1 & unfreezes ticket.
        let split = resolve_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &d2.id,
            true,
            Some(DisputeResolution::Split),
            "split into follow-up ticket",
            "user",
            Some("op"),
            now + 6_010,
        )
        .unwrap();
        assert_eq!(split.dispute.state, DisputeState::Resolved);
        assert_eq!(split.dispute.resolution, Some(DisputeResolution::Split));
        assert!(split.dispute.final_flag);
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
                .unwrap()
                .unwrap()
                .active_dispute_id,
            None
        );

        // Opening #3 dispute in wave-a triggers WaveCapExceeded (2/2).
        assert!(matches!(
            open_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &OpenDisputeInput {
                    subject_ticket_id: t1.id.clone(),
                    opened_by_session_id: "s-worker".into(),
                    scope_kind: DisputeScopeKind::ApiConsistency,
                    wave_key: Some("wave-a".into()),
                    issue_fingerprint: Some("other-issue".into()),
                    position_a: DisputePosition {
                        summary: "Another issue".into(),
                        rationale: "over cap".into(),
                        evidence_refs: vec![".knowledges/spec.md".into()],
                    },
                    position_b: None,
                },
                "oauth",
                Some("s-worker"),
                now + 6_020,
            ),
            Err(DisputeError::WaveCapExceeded {
                used: 2,
                cap: 2,
                ..
            })
        ));

        // D21 isolation: ws2 cannot see ws1 disputes or votes.
        assert!(get_dispute(conn, &ws2, &d2.id).unwrap().is_none());
        assert!(
            list_disputes(conn, &ws2, None, None, None, 50)
                .unwrap()
                .is_empty()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dispute_lost_reputation_matrix_for_final_non_claim_outcomes() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                dispute_voting_window_ms: 1_000,
                dispute_quorum_min_voters: 2,
                disputes_per_wave_cap: 10,
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        setup_session(conn, DEFAULT_WORKSPACE, "s-author", false, 4, now);
        setup_session(conn, DEFAULT_WORKSPACE, "s-challenger", false, 4, now);
        setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 4, now);

        let t = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "DisputeLost attribution matrix",
            "",
            None,
            r#"[{"op":"update","path":"src/lib.rs"}]"#,
            r#"[".knowledges/spec.md"]"#,
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        crate::tickets::try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t.id,
            "s-author",
            Some("s-author"),
            None,
            now + 1,
            Some(60_000),
        )
        .unwrap()
        .unwrap();

        let author_key = ModelReputationKey {
            provider: "google".into(),
            family: "fam-s-author".into(),
            version: "1".into(),
            effort: ReasoningEffort::High,
        };
        let mut ts = now + 10;
        let run_case = |opener: &str,
                        scope: DisputeScopeKind,
                        fp: &str,
                        resolution: DisputeResolution,
                        now_ref: &mut i64| {
            let d = open_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &OpenDisputeInput {
                    subject_ticket_id: t.id.clone(),
                    opened_by_session_id: opener.into(),
                    scope_kind: scope,
                    wave_key: Some("wave-matrix".into()),
                    issue_fingerprint: Some(fp.into()),
                    position_a: DisputePosition {
                        summary: format!("case {fp}"),
                        rationale: "verified".into(),
                        evidence_refs: vec![".knowledges/spec.md".into()],
                    },
                    position_b: None,
                },
                "oauth",
                Some(opener),
                *now_ref,
            )
            .unwrap();
            let close_ts = *now_ref + 2_000;
            resolve_dispute(
                conn,
                DEFAULT_WORKSPACE,
                &d.id,
                true,
                Some(resolution),
                "matrix resolution",
                "user",
                Some("op"),
                close_ts,
            )
            .unwrap();
            *now_ref = close_ts + 10;
        };

        // 1. External challenger + Approve (final) -> penalizes author (0 -> 1).
        run_case(
            "s-challenger",
            DisputeScopeKind::ReviewDecision,
            "ext-approve",
            DisputeResolution::Approve,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            1
        );

        // 2. External challenger + Reject (final) -> no penalty (stays 1).
        run_case(
            "s-challenger",
            DisputeScopeKind::ReviewDecision,
            "ext-reject",
            DisputeResolution::Reject,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            1
        );

        // 3. Author appeal + Reject (final) -> penalizes author (1 -> 2).
        run_case(
            "s-author",
            DisputeScopeKind::SpecCompliance,
            "author-reject",
            DisputeResolution::Reject,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            2
        );

        // 4. Author appeal + Approve (final) -> no penalty (stays 2).
        run_case(
            "s-author",
            DisputeScopeKind::SpecCompliance,
            "author-approve",
            DisputeResolution::Approve,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            2
        );

        // 5. Split (final) -> no penalty (stays 2).
        run_case(
            "s-challenger",
            DisputeScopeKind::ApiConsistency,
            "ext-split",
            DisputeResolution::Split,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            2
        );

        // 6. DisagreeAndCommit (non-final) -> no penalty (stays 2).
        run_case(
            "s-challenger",
            DisputeScopeKind::TestResult,
            "ext-dac",
            DisputeResolution::DisagreeAndCommit,
            &mut ts,
        );
        assert_eq!(
            get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
                .unwrap()
                .unwrap()
                .disputes_lost,
            2
        );

        // 7. ClaimDecision + external challenger + Approve (final) -> never penalizes (stays 2).
        run_case(
            "s-challenger",
            DisputeScopeKind::ClaimDecision,
            "claim-approve",
            DisputeResolution::Approve,
            &mut ts,
        );
        let final_rep = get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap();
        assert_eq!(final_rep.tickets_completed, 4);
        assert_eq!(final_rep.disputes_lost, 2);
        assert!((final_rep.acceptance_rate - (4.0 / 6.0)).abs() < 1e-9);

        let audit_lost: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2
                   AND action = 'reputation.updated'
                   AND json_extract(metadata_json, '$.outcome') = 'dispute_lost'",
                params![DEFAULT_WORKSPACE, t.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_lost, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn spec_line_validation_transition_audit_author_exclusion_and_latest_event_id() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let ws_disk = create_workspace(
            conn,
            &NewWorkspace {
                slug: format!("ws-p2-spec-{}", std::process::id()),
                title: "P2 Spec WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-p2-spec".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
        .id;

        std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
        std::fs::write(dir.join(".knowledges/spec.md"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
        record_knowledge_read(
            conn,
            &ws_disk,
            "s-reader",
            ".knowledges/spec.md",
            "sha-spec",
            now,
        )
        .unwrap();
        // Empty project_dir on DEFAULT_WORKSPACE must fail closed for spec:<path>:<line>.
        record_knowledge_read(
            conn,
            DEFAULT_WORKSPACE,
            "s-reader",
            ".knowledges/spec.md",
            "sha-spec",
            now,
        )
        .unwrap();

        let t = create_ticket_with_manifest_and_requirements(
            conn,
            &ws_disk,
            "Spec line check",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        let ev_ws = verify_evidence_refs(
            conn,
            &ws_disk,
            &t.id,
            "s-reader",
            &[
                "spec:.knowledges/spec.md:5".into(),
                "spec:.knowledges/spec.md:6".into(),
                "spec:.knowledges/missing.md:1".into(),
                "knowledge:.knowledges/spec.md".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            ev_ws.verified_refs,
            vec![
                "spec:.knowledges/spec.md:5",
                "knowledge:.knowledges/spec.md"
            ]
        );
        assert_eq!(
            ev_ws.unverified_refs,
            vec![
                "spec:.knowledges/spec.md:6",
                "spec:.knowledges/missing.md:1"
            ]
        );

        let ev_empty_proj = verify_evidence_refs(
            conn,
            DEFAULT_WORKSPACE,
            "t-any",
            "s-reader",
            &["spec:.knowledges/spec.md:1".into()],
        )
        .unwrap();
        assert!(ev_empty_proj.verified_refs.is_empty());

        // Transition audit records mcp_session_id so author exclusion survives later reassignment.
        setup_session(conn, &ws_disk, "s-prev-owner", false, 3, now);
        crate::tickets::try_claim_with_capability(
            conn,
            &ws_disk,
            &t.id,
            "s-prev-owner",
            Some("s-prev-owner"),
            None,
            now + 1,
            Some(60_000),
        )
        .unwrap()
        .unwrap();
        transition(
            conn,
            &ws_disk,
            &t.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("s-prev-owner"),
            "working",
            now + 2,
        )
        .unwrap();
        // Remove ticket.claim audit row & clear ticket session so ONLY ticket.transition proves authorship.
        conn.execute(
            "DELETE FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim'",
            params![ws_disk, t.id],
        )
        .unwrap();
        conn.execute(
            "UPDATE tickets SET mcp_session_id = NULL, created_by_session_id = NULL WHERE workspace_id = ?1 AND id = ?2",
            params![ws_disk, t.id],
        )
        .unwrap();
        assert!(is_session_ticket_author(conn, &ws_disk, &t.id, "s-prev-owner").unwrap());
        assert!(!is_session_ticket_author(conn, &ws_disk, &t.id, "s-reader").unwrap());

        // latest_governance_event_id matches durable audit_log row & isolates workspaces (D21).
        let disp = open_dispute(
            conn,
            &ws_disk,
            &OpenDisputeInput {
                subject_ticket_id: t.id.clone(),
                opened_by_session_id: "s-reader".into(),
                scope_kind: DisputeScopeKind::SpecCompliance,
                wave_key: Some("wave-p2".into()),
                issue_fingerprint: Some("line-check".into()),
                position_a: DisputePosition {
                    summary: "Line 5 conflict".into(),
                    rationale: "confirmed".into(),
                    evidence_refs: vec!["spec:.knowledges/spec.md:5".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-reader"),
            now + 10,
        )
        .unwrap();
        let opened_id =
            latest_governance_event_id(conn, &ws_disk, "dispute.opened", Some(&disp.id))
                .unwrap()
                .unwrap();
        assert!(!opened_id.is_empty());
        assert!(
            latest_governance_event_id(conn, DEFAULT_WORKSPACE, "dispute.opened", Some(&disp.id))
                .unwrap()
                .is_none()
        );
        assert!(
            latest_governance_event_id(conn, &ws_disk, "workspace.log", None)
                .unwrap()
                .is_none()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_sh_6_ticket_emergency_escalated_cursor_and_catchup() {
        let (dir, db, now) = setup();
        let conn = db.conn();
        let ws_other = create_workspace(
            conn,
            &NewWorkspace {
                slug: "ws-emg-other".into(),
                title: "Other Emergency WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "emg-other".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
        .id;

        let mk_due_emergency = |ws: &str, title: &str, due_at: i64| -> String {
            let t = crate::tickets::create_ticket(conn, ws, title, "", "[]", None, now).unwrap();
            conn.execute(
                "UPDATE tickets
                    SET state = 'requested',
                        request_urgency = 'emergency',
                        created_by_session_id = 's-creator',
                        emergency_at = ?1
                  WHERE workspace_id = ?2 AND id = ?3",
                params![due_at, ws, t.id],
            )
            .unwrap();
            t.id
        };

        let t1 = mk_due_emergency(DEFAULT_WORKSPACE, "Emergency 1", now + 10);
        let t2 = mk_due_emergency(DEFAULT_WORKSPACE, "Emergency 2", now + 10);
        let t_other = mk_due_emergency(&ws_other, "Other Emergency", now + 10);

        // Escalate t1 and t2 at the exact same millisecond to exercise `(created_at, id)` tie-breaking.
        let escalated = crate::tickets::escalate_due_emergency_requests(conn, now + 20).unwrap();
        assert_eq!(escalated.len(), 3);

        let id1 =
            latest_governance_event_id(conn, DEFAULT_WORKSPACE, "ticket.emergency", Some(&t1))
                .unwrap()
                .expect("expected audit cursor for t1");
        let id2 =
            latest_governance_event_id(conn, DEFAULT_WORKSPACE, "ticket.emergency", Some(&t2))
                .unwrap()
                .expect("expected audit cursor for t2");
        assert_ne!(id1, id2);
        assert!(
            latest_governance_event_id(conn, &ws_other, "ticket.emergency", Some(&t1))
                .unwrap()
                .is_none()
        );
        assert!(
            latest_governance_event_id(conn, &ws_other, "ticket.emergency", Some(&t_other))
                .unwrap()
                .is_some()
        );

        let all_default =
            list_governance_events(conn, Some(DEFAULT_WORKSPACE), Some(0), None, 20).unwrap();
        assert_eq!(all_default.len(), 2);
        assert!(all_default.iter().all(|e| e.event == "ticket.emergency"));
        assert!(
            all_default
                .iter()
                .all(|e| e.action == "ticket.emergency_escalated")
        );

        let first = &all_default[0];
        let second = &all_default[1];
        let after_first =
            list_governance_events(conn, Some(DEFAULT_WORKSPACE), None, Some(&first.id), 20)
                .unwrap();
        assert_eq!(after_first.len(), 1);
        assert_eq!(after_first[0].id, second.id);
        assert_eq!(after_first[0].event, "ticket.emergency");

        let other_only = list_governance_events(conn, Some(&ws_other), Some(0), None, 20).unwrap();
        assert_eq!(other_only.len(), 1);
        assert_eq!(other_only[0].target_id, t_other);

        std::fs::remove_dir_all(&dir).ok();
    }
}
