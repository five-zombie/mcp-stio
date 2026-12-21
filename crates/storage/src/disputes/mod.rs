//! SQLite store and server-side governance engine for F39 disputes (`migrations/0075_disputes.sql`, `0076_dispute_votes.sql`).
//!
//! All queries are strictly scoped by `workspace_id` (`D21`). Evidence verification, author
//! exclusion, voter role (`lead` vs `worker`), F38 reputation weight multipliers, quorum,
//! `>= 2/3` supermajority auto-resolution, finality, and `disputes_per_wave_cap` are enforced
//! exclusively server-side inside SQLite transactions.

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::disputes::{
    BallotSnapshot, DisputePosition, DisputeResolution, DisputeScopeKind, DisputeState,
    DisputeTally, VoteChoice, VoterRole,
};

use crate::db::{DbError, map_sql_err, rollback_tx};

mod events;
mod evidence;
mod lifecycle;
#[cfg(test)]
mod tests;

pub use events::{GovernanceEvent, latest_governance_event_id, list_governance_events};
use evidence::{
    compute_session_reputation_multiplier, record_dispute_lost_if_applicable,
    unfreeze_ticket_for_dispute,
};
pub use evidence::{is_session_ticket_author, verify_evidence_refs};
pub use lifecycle::{
    cast_vote, disagree_and_commit, evaluate_due_disputes, open_dispute, resolve_dispute,
};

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

pub(super) fn from_sql(e: rusqlite::Error, ctx: &str) -> DisputeError {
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

pub(super) fn commit_or_rollback<T>(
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

pub(super) fn row_to_dispute(r: &rusqlite::Row<'_>) -> rusqlite::Result<DisputeRecord> {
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

pub(super) fn row_to_vote(r: &rusqlite::Row<'_>) -> rusqlite::Result<DisputeVoteRecord> {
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
