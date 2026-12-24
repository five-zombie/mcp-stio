//! Scoped, audited SRP waiver types and technical-specificity validators (`FR-18.8`).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::config::{
    DEFAULT_WAIVER_MIN_CHARS, DEFAULT_WAIVER_MIN_TOKENS, SrpGateConfig, SrpGateMode, SrpRule,
};

const VAGUE_REASON_TOKENS: &[&str] = &[
    "a",
    "an",
    "the",
    "and",
    "or",
    "of",
    "to",
    "in",
    "is",
    "are",
    "was",
    "were",
    "for",
    "with",
    "this",
    "that",
    "it",
    "its",
    "be",
    "on",
    "as",
    "by",
    "at",
    "from",
    "has",
    "have",
    "not",
    "no",
    "yes",
    "also",
    "into",
    "same",
    "code",
    "function",
    "functions",
    "fine",
    "ok",
    "okay",
    "good",
    "better",
    "works",
    "needed",
    "using",
    "use",
    "new",
    "existing",
    "because",
    "so",
    "we",
    "my",
    "our",
    "you",
    "just",
    "only",
    "temp",
    "temporary",
    "later",
    "fix",
    "cleanup",
    "clean",
    "tidy",
    "refactor",
    "refactoring",
    "simple",
    "quick",
    "easy",
    "biar",
    "rapi",
    "bersih",
    "saja",
    "aja",
    "cuma",
    "buat",
    "untuk",
    "yang",
    "dengan",
    "agar",
    "supaya",
    "dan",
    "atau",
    "di",
    "ke",
    "ini",
    "itu",
    "sementara",
    "nanti",
    "kode",
    "fungsi",
    "bagus",
    "lebih",
    "baik",
    "karena",
    "perlu",
    "pakai",
];

/// Scoped, audited waiver attached to a single `(rule, target_symbol)` pair (`FR-18.8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrpWaiver {
    pub rule: String,
    pub target_symbol: String,
    pub reason: String,
}

/// Validated waiver outcome including whether operator/lead sign-off is required (`strict`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpWaiverValidation {
    pub approved: Vec<SrpWaiver>,
    pub requires_lead_approval: bool,
}

/// Typed validation error for [`validate_srp_waiver`] and [`validate_srp_waivers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrpWaiverError {
    GlobalBypassForbidden(String),
    UnknownRule(String),
    EmptyTarget,
    ReasonTooShort { len: usize, min: usize },
    ReasonTooVague { distinct_tokens: usize, min: usize },
    QuotaExceeded { requested: usize, max: usize },
}

impl std::fmt::Display for SrpWaiverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GlobalBypassForbidden(val) => write!(
                f,
                "global SRP bypass '{val}' is forbidden; waivers must scope to one rule and symbol"
            ),
            Self::UnknownRule(rule) => write!(f, "unknown SRP waiver rule '{rule}'"),
            Self::EmptyTarget => write!(f, "SRP waiver target_symbol must not be empty"),
            Self::ReasonTooShort { len, min } => {
                write!(f, "SRP waiver reason too short ({len} chars; min {min})")
            }
            Self::ReasonTooVague {
                distinct_tokens,
                min,
            } => write!(
                f,
                "SRP waiver reason lacks technical specificity ({distinct_tokens} non-vague tokens; min {min})"
            ),
            Self::QuotaExceeded { requested, max } => write!(
                f,
                "SRP waiver quota exceeded ({requested} total waivers; max {max} per ticket)"
            ),
        }
    }
}

impl std::error::Error for SrpWaiverError {}

fn distinct_technical_tokens(reason: &str) -> HashSet<String> {
    reason
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .map(|tok| tok.trim_matches(|c| c == '_' || c == '-'))
        .filter(|tok| tok.len() >= 3 && !VAGUE_REASON_TOKENS.contains(tok))
        .map(str::to_string)
        .collect()
}

/// Validate a single scoped SRP waiver (`FR-18.8`).
pub fn validate_srp_waiver(waiver: &SrpWaiver) -> Result<(), SrpWaiverError> {
    let rule_raw = waiver.rule.trim();
    if matches!(
        rule_raw.to_ascii_lowercase().as_str(),
        "*" | "all" | "skip_srp_gate"
    ) {
        return Err(SrpWaiverError::GlobalBypassForbidden(rule_raw.to_string()));
    }
    SrpRule::parse(rule_raw).map_err(|_| SrpWaiverError::UnknownRule(rule_raw.to_string()))?;

    let target = waiver.target_symbol.trim();
    if matches!(target, "*" | "all") {
        return Err(SrpWaiverError::GlobalBypassForbidden(target.to_string()));
    }
    if target.is_empty() {
        return Err(SrpWaiverError::EmptyTarget);
    }

    let reason = waiver.reason.trim();
    let len = reason.chars().count();
    if len < DEFAULT_WAIVER_MIN_CHARS {
        return Err(SrpWaiverError::ReasonTooShort {
            len,
            min: DEFAULT_WAIVER_MIN_CHARS,
        });
    }
    let tokens = distinct_technical_tokens(reason);
    if tokens.len() < DEFAULT_WAIVER_MIN_TOKENS {
        return Err(SrpWaiverError::ReasonTooVague {
            distinct_tokens: tokens.len(),
            min: DEFAULT_WAIVER_MIN_TOKENS,
        });
    }
    Ok(())
}

/// Validate a batch of scoped waivers against per-ticket quota and mode policy (`FR-18.8`).
pub fn validate_srp_waivers(
    waivers: &[SrpWaiver],
    already_used: usize,
    cfg: &SrpGateConfig,
) -> Result<SrpWaiverValidation, SrpWaiverError> {
    let total = already_used.saturating_add(waivers.len());
    if cfg.mode != SrpGateMode::Off && total > cfg.max_waivers_per_ticket {
        return Err(SrpWaiverError::QuotaExceeded {
            requested: total,
            max: cfg.max_waivers_per_ticket,
        });
    }
    for waiver in waivers {
        validate_srp_waiver(waiver)?;
    }
    Ok(SrpWaiverValidation {
        approved: waivers.to_vec(),
        requires_lead_approval: cfg.mode == SrpGateMode::Strict && !waivers.is_empty(),
    })
}
