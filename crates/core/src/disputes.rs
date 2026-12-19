//! Multi-lead governance and evidence-weighted dispute resolution domain model (F39 / RFC #3).
//!
//! Pure domain rules (no I/O, no regex) so evidence reference parsing, issue fingerprinting,
//! server-side vote weight computation, supermajority/quorum evaluation, and finality invariants
//! stay deterministic and easy to test. Operational thresholds come from `workspace_capability_policy`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capability::normalize_knowledge_ref_path;

/// Base ballot weight for a worker session with verified evidence (RFC #3).
pub const WORKER_VOTE_BASE_WEIGHT: f64 = 1.0;
/// Base ballot weight for a delegated lead session with verified evidence (RFC #3).
pub const LEAD_VOTE_BASE_WEIGHT: f64 = 2.0;
/// Supermajority fraction required to auto-resolve (`>= 2/3` of binding weighted votes).
pub const SUPERMAJORITY_THRESHOLD: f64 = 2.0 / 3.0;
/// Minimum distinct binding voters required regardless of policy so a single lead cannot decide alone.
pub const MIN_COLLECTIVE_VOTERS: u32 = 2;
/// Comparison tolerance for floating-point vote weight checks.
pub const WEIGHT_EPSILON: f64 = 1e-9;

/// Maximum evidence reference strings accepted on a dispute position or vote.
pub const MAX_EVIDENCE_REFS: usize = 32;
/// Maximum character length for short identifiers (`wave_key`, `issue_fingerprint`, ref string).
pub const MAX_DISPUTE_FIELD_LEN: usize = 256;
/// Maximum character length for summaries and rationales.
pub const MAX_DISPUTE_TEXT_LEN: usize = 2_048;

/// Verifiable claim categories eligible for worker/lead dispute voting (RFC #3 scope limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisputeScopeKind {
    TestResult,
    SpecCompliance,
    ApiConsistency,
    VerificationGate,
    ReviewDecision,
    ClaimDecision,
}

impl DisputeScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TestResult => "test_result",
            Self::SpecCompliance => "spec_compliance",
            Self::ApiConsistency => "api_consistency",
            Self::VerificationGate => "verification_gate",
            Self::ReviewDecision => "review_decision",
            Self::ClaimDecision => "claim_decision",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "test_result" => Ok(Self::TestResult),
            "spec_compliance" => Ok(Self::SpecCompliance),
            "api_consistency" => Ok(Self::ApiConsistency),
            "verification_gate" => Ok(Self::VerificationGate),
            "review_decision" => Ok(Self::ReviewDecision),
            "claim_decision" => Ok(Self::ClaimDecision),
            other => Err(format!(
                "invalid scope_kind '{other}': expected test_result, spec_compliance, api_consistency, verification_gate, review_decision, or claim_decision"
            )),
        }
    }
}

/// Dispute lifecycle state matching `disputes.state` CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisputeState {
    Open,
    Voting,
    Resolved,
    Escalated,
}

impl DisputeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Voting => "voting",
            Self::Resolved => "resolved",
            Self::Escalated => "escalated",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "voting" => Ok(Self::Voting),
            "resolved" => Ok(Self::Resolved),
            "escalated" => Ok(Self::Escalated),
            other => Err(format!(
                "invalid dispute state '{other}': expected open, voting, resolved, or escalated"
            )),
        }
    }

    /// Returns `true` when the ticket remains frozen awaiting resolution.
    pub fn holds_ticket(self) -> bool {
        matches!(self, Self::Open | Self::Voting | Self::Escalated)
    }

    /// Returns `true` when new ballots may still be recorded.
    pub fn accepts_votes(self) -> bool {
        matches!(self, Self::Open | Self::Voting)
    }
}

/// Dispute resolution outcome matching `disputes.resolution` CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisputeResolution {
    Approve,
    Reject,
    Split,
    EscalatedToHuman,
    DisagreeAndCommit,
}

impl DisputeResolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Split => "split",
            Self::EscalatedToHuman => "escalated_to_human",
            Self::DisagreeAndCommit => "disagree_and_commit",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "approve" => Ok(Self::Approve),
            "reject" => Ok(Self::Reject),
            "split" => Ok(Self::Split),
            "escalated_to_human" => Ok(Self::EscalatedToHuman),
            "disagree_and_commit" => Ok(Self::DisagreeAndCommit),
            other => Err(format!(
                "invalid dispute resolution '{other}': expected approve, reject, split, escalated_to_human, or disagree_and_commit"
            )),
        }
    }

    /// Resolutions that permanently seal `(workspace_id, subject_ticket_id, issue_fingerprint)`.
    pub fn is_final(self) -> bool {
        matches!(self, Self::Approve | Self::Reject | Self::Split)
    }
}

/// Server-derived voter role matching `dispute_votes.voter_role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoterRole {
    Worker,
    Lead,
}

impl VoterRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Worker => "worker",
            Self::Lead => "lead",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "worker" => Ok(Self::Worker),
            "lead" => Ok(Self::Lead),
            other => Err(format!(
                "invalid voter_role '{other}': expected worker or lead"
            )),
        }
    }

    pub fn base_weight(self) -> f64 {
        match self {
            Self::Worker => WORKER_VOTE_BASE_WEIGHT,
            Self::Lead => LEAD_VOTE_BASE_WEIGHT,
        }
    }
}

/// Ballot choice matching `dispute_votes.vote` (`up` supports position A, `down` supports position B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VoteChoice {
    Up,
    Down,
}

impl VoteChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "up" | "approve" | "support_a" => Ok(Self::Up),
            "down" | "reject" | "support_b" => Ok(Self::Down),
            other => Err(format!("invalid vote '{other}': expected up or down")),
        }
    }
}

/// One side (`position_a` or `position_b`) of a dispute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DisputePosition {
    pub summary: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

impl DisputePosition {
    pub fn normalized(&self, field_label: &str, require_summary: bool) -> Result<Self, String> {
        let summary = self.summary.trim().to_string();
        let rationale = self.rationale.trim().to_string();
        validate_text(
            field_label,
            &summary,
            !require_summary,
            MAX_DISPUTE_TEXT_LEN,
        )?;
        validate_text(
            &format!("{field_label}.rationale"),
            &rationale,
            true,
            MAX_DISPUTE_TEXT_LEN,
        )?;
        let evidence_refs = normalize_evidence_ref_list(&self.evidence_refs)?;
        Ok(Self {
            summary,
            rationale,
            evidence_refs,
        })
    }
}

/// Parsed, server-verifiable evidence reference (no regex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedEvidenceRef {
    /// Knowledge file read verified against `session_knowledge_reads` (`knowledge:<path>` or bare path).
    KnowledgeRead { path: String },
    /// Spec file + positive 1-based line verified against `session_knowledge_reads` (`spec:<path>:<line>`).
    SpecLine { path: String, line: u64 },
    /// Verification gate record verified against `ticket_command_verifications` (`verification:<alias_or_id>`).
    VerificationGate { target: String },
    /// Edit provenance row verified against `edit_provenance` (`provenance:<id>`).
    EditProvenance { id: i64 },
}

/// Validates and deduplicates a list of evidence reference strings.
pub fn normalize_evidence_ref_list(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_EVIDENCE_REFS {
        return Err(format!(
            "evidence_refs exceeds maximum of {MAX_EVIDENCE_REFS} entries"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim();
        validate_text("evidence_ref", trimmed, false, MAX_DISPUTE_FIELD_LEN)?;
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Parses a single evidence reference string into a server-verifiable target without regex.
///
/// Supported formats:
/// - `knowledge:<relative/path>` (or bare `<relative/path>`)
/// - `spec:<relative/path>:<line>` (or `<relative/path>#L<line>`)
/// - `verification:<command_id_or_alias>` (or `cmd:<command_id_or_alias>`)
/// - `provenance:<numeric_id>`
pub fn parse_evidence_ref(raw: &str) -> Result<ParsedEvidenceRef, String> {
    let trimmed = raw.trim();
    validate_text("evidence_ref", trimmed, false, MAX_DISPUTE_FIELD_LEN)?;

    if let Some(rest) =
        strip_prefix_ci(trimmed, "verification:").or_else(|| strip_prefix_ci(trimmed, "cmd:"))
    {
        let target = rest.trim();
        if target.is_empty()
            || target.contains('\0')
            || target.contains('/')
            || target.contains('\\')
        {
            return Err(format!("invalid verification evidence ref '{trimmed}'"));
        }
        return Ok(ParsedEvidenceRef::VerificationGate {
            target: target.to_string(),
        });
    }

    if let Some(rest) = strip_prefix_ci(trimmed, "provenance:") {
        let id = rest.trim().parse::<i64>().map_err(|_| {
            format!("invalid provenance evidence ref '{trimmed}': expected integer id")
        })?;
        if id <= 0 {
            return Err(format!(
                "invalid provenance evidence ref '{trimmed}': id must be positive"
            ));
        }
        return Ok(ParsedEvidenceRef::EditProvenance { id });
    }

    if let Some(rest) = strip_prefix_ci(trimmed, "spec:") {
        let (path_raw, line_raw) = rest.rsplit_once(':').ok_or_else(|| {
            format!("invalid spec evidence ref '{trimmed}': expected spec:<path>:<line>")
        })?;
        let path = normalize_knowledge_ref_path(path_raw)?;
        let line = line_raw
            .trim()
            .trim_start_matches(['L', 'l'])
            .parse::<u64>()
            .map_err(|_| format!("invalid spec line number in '{trimmed}'"))?;
        if line == 0 {
            return Err(format!(
                "invalid spec line number in '{trimmed}': must be >= 1"
            ));
        }
        return Ok(ParsedEvidenceRef::SpecLine { path, line });
    }

    if let Some(rest) = strip_prefix_ci(trimmed, "knowledge:") {
        let path = normalize_knowledge_ref_path(rest)?;
        return Ok(ParsedEvidenceRef::KnowledgeRead { path });
    }

    // Bare `<path>#L<line>` shorthand for spec line.
    if let Some((path_raw, frag)) = trimmed.split_once('#')
        && let Some(line_str) = frag.strip_prefix('L').or_else(|| frag.strip_prefix('l'))
    {
        let path = normalize_knowledge_ref_path(path_raw)?;
        let line = line_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid spec line anchor in '{trimmed}'"))?;
        if line == 0 {
            return Err(format!(
                "invalid spec line anchor in '{trimmed}': must be >= 1"
            ));
        }
        return Ok(ParsedEvidenceRef::SpecLine { path, line });
    }

    // Fallback: relative knowledge path read via `knowledge.read` / `file.read`.
    let path = normalize_knowledge_ref_path(trimmed)?;
    Ok(ParsedEvidenceRef::KnowledgeRead { path })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

/// Computes a deterministic lowercase SHA-256 fingerprint for finality deduplication.
pub fn compute_issue_fingerprint(scope_kind: DisputeScopeKind, topic: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scope_kind.as_str().as_bytes());
    hasher.update(b":");
    let collapsed = topic
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    hasher.update(collapsed.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes a ballot's server-side weight strictly from role, evidence, author exclusion, and F38 reputation.
pub fn compute_vote_weight(
    role: VoterRole,
    verified_evidence_count: usize,
    author_excluded: bool,
    reputation_multiplier: f64,
) -> f64 {
    if author_excluded || verified_evidence_count == 0 {
        return 0.0;
    }
    if !reputation_multiplier.is_finite() {
        return 0.0;
    }
    role.base_weight() * reputation_multiplier.clamp(0.0, 1.0)
}

/// Minimal ballot record consumed by `evaluate_tally`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BallotSnapshot {
    pub session_key: String,
    pub voter_role: VoterRole,
    pub vote: VoteChoice,
    pub verified_evidence_count: usize,
    pub author_excluded: bool,
    pub computed_weight: f64,
}

/// Outcome suggested by `evaluate_tally`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TallyDecision {
    PendingWindow,
    AutoResolve { resolution: DisputeResolution },
    NeedsEscalation { reason: String },
}

/// Aggregated tally summary returned to MCP clients, Control Plane API, and audit logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisputeTally {
    pub total_votes_recorded: usize,
    pub distinct_binding_voters: u32,
    pub excluded_author_votes: usize,
    pub unverified_evidence_votes: usize,
    pub up_weight: f64,
    pub down_weight: f64,
    pub total_weight: f64,
    pub up_ratio: f64,
    pub down_ratio: f64,
    pub quorum_required: u32,
    pub quorum_met: bool,
    pub window_closed: bool,
    pub decision: TallyDecision,
}

/// Evaluates ballots deterministically against quorum, collective minimum, voting window, and `>= 2/3` supermajority.
pub fn evaluate_tally(
    ballots: &[BallotSnapshot],
    voting_closes_at: Option<i64>,
    quorum_min_voters: u32,
    now_ms: i64,
) -> DisputeTally {
    let mut seen_sessions = BTreeSet::new();
    let mut distinct_binding_voters = 0u32;
    let mut excluded_author_votes = 0usize;
    let mut unverified_evidence_votes = 0usize;
    let mut up_weight = 0.0_f64;
    let mut down_weight = 0.0_f64;

    for b in ballots {
        if !seen_sessions.insert(b.session_key.trim().to_string()) {
            continue;
        }
        if b.author_excluded {
            excluded_author_votes += 1;
            continue;
        }
        if b.verified_evidence_count == 0 || b.computed_weight <= WEIGHT_EPSILON {
            unverified_evidence_votes += 1;
            continue;
        }
        distinct_binding_voters = distinct_binding_voters.saturating_add(1);
        match b.vote {
            VoteChoice::Up => up_weight += b.computed_weight,
            VoteChoice::Down => down_weight += b.computed_weight,
        }
    }

    let total_weight = up_weight + down_weight;
    let (up_ratio, down_ratio) = if total_weight > WEIGHT_EPSILON {
        (up_weight / total_weight, down_weight / total_weight)
    } else {
        (0.0, 0.0)
    };
    let quorum_required = quorum_min_voters.max(MIN_COLLECTIVE_VOTERS);
    let quorum_met = distinct_binding_voters >= quorum_required;
    let window_closed = voting_closes_at.is_some_and(|closes| closes > 0 && now_ms >= closes);

    let decision = if !window_closed {
        TallyDecision::PendingWindow
    } else if !quorum_met || total_weight <= WEIGHT_EPSILON {
        TallyDecision::NeedsEscalation {
            reason: "quorum_not_met".to_string(),
        }
    } else if up_ratio + WEIGHT_EPSILON >= SUPERMAJORITY_THRESHOLD {
        TallyDecision::AutoResolve {
            resolution: DisputeResolution::Approve,
        }
    } else if down_ratio + WEIGHT_EPSILON >= SUPERMAJORITY_THRESHOLD {
        TallyDecision::AutoResolve {
            resolution: DisputeResolution::Reject,
        }
    } else if (up_weight - down_weight).abs() <= WEIGHT_EPSILON {
        TallyDecision::NeedsEscalation {
            reason: "tie".to_string(),
        }
    } else {
        TallyDecision::NeedsEscalation {
            reason: "no_supermajority".to_string(),
        }
    };

    DisputeTally {
        total_votes_recorded: ballots.len(),
        distinct_binding_voters,
        excluded_author_votes,
        unverified_evidence_votes,
        up_weight,
        down_weight,
        total_weight,
        up_ratio,
        down_ratio,
        quorum_required,
        quorum_met,
        window_closed,
        decision,
    }
}

pub fn validate_text(
    field: &str,
    value: &str,
    allow_empty: bool,
    max_len: usize,
) -> Result<(), String> {
    if value.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(format!("{field} must not be empty"))
        };
    }
    if value.contains('\0') {
        return Err(format!("{field} must not contain NUL bytes"));
    }
    if value.chars().count() > max_len {
        return Err(format!(
            "{field} exceeds maximum length of {max_len} characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ballot(
        session: &str,
        role: VoterRole,
        vote: VoteChoice,
        verified_ev: usize,
        excluded: bool,
        rep: f64,
    ) -> BallotSnapshot {
        BallotSnapshot {
            session_key: session.to_string(),
            voter_role: role,
            vote,
            verified_evidence_count: verified_ev,
            author_excluded: excluded,
            computed_weight: compute_vote_weight(role, verified_ev, excluded, rep),
        }
    }

    #[test]
    fn parses_evidence_refs_without_regex_and_blocks_traversal() {
        assert_eq!(
            parse_evidence_ref("knowledge:.knowledges/docs/prd.md").unwrap(),
            ParsedEvidenceRef::KnowledgeRead {
                path: ".knowledges/docs/prd.md".into()
            }
        );
        assert_eq!(
            parse_evidence_ref("spec:.knowledges/docs/prd.md:42").unwrap(),
            ParsedEvidenceRef::SpecLine {
                path: ".knowledges/docs/prd.md".into(),
                line: 42
            }
        );
        assert_eq!(
            parse_evidence_ref(".knowledges/docs/prd.md#L7").unwrap(),
            ParsedEvidenceRef::SpecLine {
                path: ".knowledges/docs/prd.md".into(),
                line: 7
            }
        );
        assert_eq!(
            parse_evidence_ref("verification:go-test").unwrap(),
            ParsedEvidenceRef::VerificationGate {
                target: "go-test".into()
            }
        );
        assert_eq!(
            parse_evidence_ref("provenance:17").unwrap(),
            ParsedEvidenceRef::EditProvenance { id: 17 }
        );
        assert!(parse_evidence_ref("knowledge:../secret.md").is_err());
        assert!(parse_evidence_ref("spec:.knowledges/a.md:0").is_err());
        assert!(parse_evidence_ref("provenance:-1").is_err());
        assert!(parse_evidence_ref("verification:../bad").is_err());
    }

    #[test]
    fn computes_weights_enforcing_evidence_and_author_exclusion() {
        assert_eq!(compute_vote_weight(VoterRole::Lead, 0, false, 1.0), 0.0);
        assert_eq!(compute_vote_weight(VoterRole::Lead, 2, true, 1.0), 0.0);
        assert!((compute_vote_weight(VoterRole::Worker, 1, false, 0.8) - 0.8).abs() < 1e-9);
        assert!((compute_vote_weight(VoterRole::Lead, 1, false, 0.8) - 1.6).abs() < 1e-9);
        // Clamp out-of-range or NaN multipliers safely.
        assert_eq!(
            compute_vote_weight(VoterRole::Worker, 1, false, f64::NAN),
            0.0
        );
        assert!((compute_vote_weight(VoterRole::Worker, 1, false, 5.0) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn tally_enforces_window_quorum_collective_min_and_two_thirds_supermajority() {
        // Single lead cannot auto-resolve even when policy quorum_min_voters is 1.
        let single_lead = vec![ballot(
            "s-lead",
            VoterRole::Lead,
            VoteChoice::Up,
            1,
            false,
            1.0,
        )];
        let t_single = evaluate_tally(&single_lead, Some(100), 1, 200);
        assert!(!t_single.quorum_met);
        assert_eq!(t_single.quorum_required, 2);
        assert!(matches!(
            t_single.decision,
            TallyDecision::NeedsEscalation { .. }
        ));

        // 3 evidence-backed workers (0.8 each = 2.4 total) vs 1 wrong lead (0.5 * 2.0 = 1.0) -> 2.4/3.4 = 0.7058 >= 2/3 -> Approve!
        let workers_override_lead = vec![
            ballot("s-lead", VoterRole::Lead, VoteChoice::Down, 1, false, 0.5),
            ballot("s-w1", VoterRole::Worker, VoteChoice::Up, 1, false, 0.8),
            ballot("s-w2", VoterRole::Worker, VoteChoice::Up, 1, false, 0.8),
            ballot("s-w3", VoterRole::Worker, VoteChoice::Up, 1, false, 0.8),
            // Author and bare-opinion votes contribute 0 weight and do not count toward quorum.
            ballot(
                "s-author",
                VoterRole::Worker,
                VoteChoice::Down,
                2,
                true,
                1.0,
            ),
            ballot("s-bare", VoterRole::Worker, VoteChoice::Down, 0, false, 1.0),
        ];
        let pending = evaluate_tally(&workers_override_lead, Some(500), 3, 200);
        assert_eq!(pending.decision, TallyDecision::PendingWindow);

        let closed = evaluate_tally(&workers_override_lead, Some(500), 3, 500);
        assert!(closed.quorum_met);
        assert_eq!(closed.distinct_binding_voters, 4);
        assert_eq!(closed.excluded_author_votes, 1);
        assert_eq!(closed.unverified_evidence_votes, 1);
        assert_eq!(
            closed.decision,
            TallyDecision::AutoResolve {
                resolution: DisputeResolution::Approve
            }
        );

        // Exact tie escalates to human.
        let tie = vec![
            ballot("s-a", VoterRole::Worker, VoteChoice::Up, 1, false, 0.8),
            ballot("s-b", VoterRole::Worker, VoteChoice::Down, 1, false, 0.8),
            ballot("s-c", VoterRole::Worker, VoteChoice::Up, 1, false, 0.4),
            ballot("s-d", VoterRole::Worker, VoteChoice::Down, 1, false, 0.4),
        ];
        let t_tie = evaluate_tally(&tie, Some(100), 3, 150);
        assert_eq!(
            t_tie.decision,
            TallyDecision::NeedsEscalation {
                reason: "tie".into()
            }
        );
    }

    #[test]
    fn issue_fingerprint_normalizes_whitespace_and_case() {
        let a = compute_issue_fingerprint(DisputeScopeKind::TestResult, "  Hub_Rewrap   Reorder  ");
        let b = compute_issue_fingerprint(DisputeScopeKind::TestResult, "hub_rewrap reorder");
        let c = compute_issue_fingerprint(DisputeScopeKind::SpecCompliance, "hub_rewrap reorder");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
