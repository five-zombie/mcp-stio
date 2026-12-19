//! Capability-aware ticket requirements, Session Model Manifest, and deterministic matching (F37).
//!
//! Pure domain rules (no I/O, no regex) so effort normalization, anti-spoofing `on_prem`
//! verification, path validation, and claim-time matching stay deterministic and easy to test.
//! Operational defaults mirror `workspace_capability_policy` SQLite defaults (`audit.md §2.2`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::probes::ProbeGateStatus;
use crate::reputation::{
    DEFAULT_REPUTATION_COLD_START_RATE, DEFAULT_REPUTATION_DECAY_DAYS,
    DEFAULT_REPUTATION_MIN_SAMPLES, ModelReputationRecord, RATE_EPSILON, ReputationPolicy,
    compute_effective_reputation, derive_session_tier, lookup_reputation,
};

/// Fallback claim window for `effort_estimate = xs` (3 minutes), backed by `workspace_capability_policy`.
pub const DEFAULT_XS_CLAIM_WINDOW_MS: i64 = 180_000;
/// Fallback claim window for `effort_estimate = s` (30 minutes), backed by `workspace_capability_policy`.
pub const DEFAULT_S_CLAIM_WINDOW_MS: i64 = 1_800_000;
/// Fallback active segment window for `effort_estimate = m` (30 minutes), backed by `workspace_capability_policy`.
pub const DEFAULT_M_CLAIM_WINDOW_MS: i64 = 1_800_000;
/// Fallback maximum budgeted claim extensions for `effort_estimate = m`, backed by `workspace_capability_policy`.
pub const DEFAULT_M_MAX_CLAIM_EXTENDS: i64 = 4;

/// Upper bound on claim window policy duration (24 hours).
pub const MAX_CLAIM_WINDOW_MS: i64 = 86_400_000;
/// Upper bound on budgeted `m`-effort extensions.
pub const MAX_M_CLAIM_EXTENDS: i64 = 100;

/// Fallback dispute voting window (24 hours), backed by `workspace_capability_policy` (F39).
pub const DEFAULT_DISPUTE_VOTING_WINDOW_MS: i64 = 86_400_000;
/// Upper bound on dispute voting window (30 days).
pub const MAX_DISPUTE_VOTING_WINDOW_MS: i64 = 30 * 86_400_000;
/// Fallback minimum distinct evidence-backed voters required for dispute quorum (F39).
pub const DEFAULT_DISPUTE_QUORUM_MIN_VOTERS: u32 = 3;
/// Upper bound on configured dispute quorum voters.
pub const MAX_DISPUTE_QUORUM_MIN_VOTERS: u32 = 100;
/// Fallback cap on disputes opened within a single wave/plan (F39).
pub const DEFAULT_DISPUTES_PER_WAVE_CAP: u32 = 5;
/// Upper bound on configured disputes-per-wave cap.
pub const MAX_DISPUTES_PER_WAVE_CAP: u32 = 100;

/// Maximum concrete model entries accepted per session manifest.
pub const MAX_MANIFEST_ENTRIES_PER_SESSION: usize = 32;
/// Maximum `expertise_refs` entries accepted per ticket.
pub const MAX_EXPERTISE_REFS_PER_TICKET: usize = 32;
/// Maximum `env_requirements` entries accepted per ticket.
pub const MAX_ENV_REQUIREMENTS_PER_TICKET: usize = 32;
/// Maximum allowlist entries per category (`providers`, `endpoint_prefixes`, `credential_tags`).
pub const MAX_ALLOWLIST_ENTRIES: usize = 64;
/// Maximum character length for identifiers, refs, endpoint hints, and tags.
pub const MAX_CAPABILITY_FIELD_LEN: usize = 256;
/// Maximum character length for `completion_proof`.
pub const MAX_COMPLETION_PROOF_LEN: usize = 1_024;
/// Sanity upper bound for declared model context windows or ticket `min_context`.
pub const MAX_CONTEXT_WINDOW: u64 = 100_000_000;

/// Default thinking-budget threshold mapping `1..=4_096` tokens to `medium`.
pub const EFFORT_BUDGET_MEDIUM_MAX: i64 = 4_096;
/// Default thinking-budget threshold mapping `4_097..=16_384` tokens to `high` (`>` maps to `xhigh`).
pub const EFFORT_BUDGET_HIGH_MAX: i64 = 16_384;

/// Normalized cross-provider reasoning effort scale.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    #[default]
    Low,
    Medium,
    High,
    XHigh,
}

impl ReasoningEffort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "xhigh" => Ok(Self::XHigh),
            other => Err(format!(
                "invalid reasoning effort '{other}': expected low, medium, high, or xhigh"
            )),
        }
    }
}

/// Maps provider-specific effort labels or thinking budgets to the shared canonical scale.
///
/// Parses numeric thinking-budget expressions (`thinking_budget:<n>`, `budget_tokens:<n>`,
/// `budget:<n>`, or bare `<n>`). Returns `Ok(None)` for non-numeric labels.
pub fn parse_thinking_budget(provider: &str, raw: &str) -> Result<Option<i64>, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if let Some(budget_str) = strip_budget_prefix(&normalized) {
        let budget = budget_str.trim().parse::<i64>().map_err(|_| {
            format!("invalid thinking budget '{raw}' for provider '{provider}': expected integer")
        })?;
        return Ok(Some(budget));
    }
    if let Ok(budget) = normalized.parse::<i64>() {
        return Ok(Some(budget));
    }
    Ok(None)
}

/// Accepts canonical values (`low | medium | high | xhigh`), common provider labels
/// (`minimal`, `none`, `off`, `med`, `standard`, `enabled`, `deep`, `max`, `extra_high`),
/// and budget expressions (`thinking_budget:<n>`, `budget:<n>`, `budget_tokens:<n>`, or bare `<n>`).
pub fn normalize_reasoning_effort(provider: &str, raw: &str) -> Result<ReasoningEffort, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("reasoning effort must not be empty".to_string());
    }

    if let Some(budget) = parse_thinking_budget(provider, raw)? {
        return Ok(reasoning_from_thinking_budget(budget));
    }

    if let Ok(effort) = ReasoningEffort::parse(&normalized) {
        return Ok(effort);
    }

    match normalized.as_str() {
        "none" | "off" | "minimal" | "min" | "fast" => Ok(ReasoningEffort::Low),
        "med" | "mid" | "moderate" | "standard" | "default" | "auto" => Ok(ReasoningEffort::Medium),
        "enabled" | "thinking" | "deep" => Ok(ReasoningEffort::High),
        "x-high" | "x_high" | "extra_high" | "extra-high" | "max" | "maximum" => {
            Ok(ReasoningEffort::XHigh)
        }
        _ => Err(format!(
            "unrecognized reasoning effort '{raw}' for provider '{provider}': expected low, medium, high, xhigh, or a thinking budget"
        )),
    }
}

fn strip_budget_prefix(lower: &str) -> Option<&str> {
    for prefix in ["thinking_budget:", "budget_tokens:", "budget:"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

fn reasoning_from_thinking_budget(budget: i64) -> ReasoningEffort {
    if budget <= 0 {
        ReasoningEffort::Low
    } else if budget <= EFFORT_BUDGET_MEDIUM_MAX {
        ReasoningEffort::Medium
    } else if budget <= EFFORT_BUDGET_HIGH_MAX {
        ReasoningEffort::High
    } else {
        ReasoningEffort::XHigh
    }
}

/// Ticket effort estimate tied to claim window semantics.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum EffortEstimate {
    #[default]
    Xs,
    S,
    M,
    L,
}

impl EffortEstimate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xs => "xs",
            Self::S => "s",
            Self::M => "m",
            Self::L => "l",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xs" => Ok(Self::Xs),
            "s" => Ok(Self::S),
            "m" => Ok(Self::M),
            "l" => Ok(Self::L),
            other => Err(format!(
                "invalid effort_estimate '{other}': expected xs, s, m, or l"
            )),
        }
    }

    pub fn min_window(self) -> AvailableWindow {
        match self {
            Self::Xs => AvailableWindow::ThreeMin,
            Self::S => AvailableWindow::ThirtyMin,
            Self::M => AvailableWindow::FourHours,
            Self::L => AvailableWindow::Wave,
        }
    }
}

/// Time window declared by the session operator/agent.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum AvailableWindow {
    #[serde(rename = "3min")]
    ThreeMin,
    #[default]
    #[serde(rename = "30min")]
    ThirtyMin,
    #[serde(rename = "4h")]
    FourHours,
    #[serde(rename = "wave")]
    Wave,
}

impl AvailableWindow {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ThreeMin => "3min",
            Self::ThirtyMin => "30min",
            Self::FourHours => "4h",
            Self::Wave => "wave",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "3min" => Ok(Self::ThreeMin),
            "30min" => Ok(Self::ThirtyMin),
            "4h" => Ok(Self::FourHours),
            "wave" => Ok(Self::Wave),
            other => Err(format!(
                "invalid available_window '{other}': expected 3min, 30min, 4h, or wave"
            )),
        }
    }

    pub fn satisfies(self, effort: EffortEstimate) -> bool {
        self >= effort.min_window()
    }
}

/// Data-residency routing constraint on a ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPolicy {
    #[default]
    Any,
    OnPremOnly,
}

impl ProviderPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::OnPremOnly => "on_prem_only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "any" => Ok(Self::Any),
            "on_prem_only" => Ok(Self::OnPremOnly),
            other => Err(format!(
                "invalid provider_policy '{other}': expected any or on_prem_only"
            )),
        }
    }
}

/// Declared deployment privacy class for a model manifest entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelPrivacy {
    #[default]
    Cloud,
    OnPrem,
}

impl ModelPrivacy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::OnPrem => "on_prem",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cloud" => Ok(Self::Cloud),
            "on_prem" => Ok(Self::OnPrem),
            other => Err(format!(
                "invalid model privacy '{other}': expected cloud or on_prem"
            )),
        }
    }
}

/// Relative cost bucket used to auto-pick the cheapest sufficient model entry.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum CostClass {
    Free,
    Low,
    #[default]
    Medium,
    High,
    Frontier,
}

impl CostClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Frontier => "frontier",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "free" => Ok(Self::Free),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "frontier" => Ok(Self::Frontier),
            other => Err(format!(
                "invalid cost_class '{other}': expected free, low, medium, high, or frontier"
            )),
        }
    }
}

/// Derived display-only summary tier replacing subjective `min_model_tier` declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DerivedModelTier {
    #[default]
    Any,
    Standard,
    Frontier,
}

impl DerivedModelTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Standard => "standard",
            Self::Frontier => "frontier",
        }
    }

    /// Computes a non-authoritative display tier from a session's manifest entries.
    pub fn derive_from_manifest(models: &[ModelManifestEntry]) -> Self {
        let mut tier = Self::Any;
        for entry in models {
            let entry_tier = match entry.effort {
                ReasoningEffort::XHigh => Self::Frontier,
                ReasoningEffort::High if entry.cost_class >= CostClass::High => Self::Frontier,
                ReasoningEffort::Medium | ReasoningEffort::High => Self::Standard,
                ReasoningEffort::Low => Self::Any,
            };
            if matches!(entry_tier, Self::Frontier) {
                return Self::Frontier;
            }
            if matches!(entry_tier, Self::Standard) {
                tier = Self::Standard;
            }
        }
        tier
    }
}

/// Claim window lifecycle derived from `effort_estimate` and `WorkspaceCapabilityPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ClaimWindowBehavior {
    Fixed { window_ms: i64 },
    AutoExtend { window_ms: i64 },
    HoldAndPause { window_ms: i64, max_extends: i64 },
    PlannerAssignedOnly,
}

/// Server-configured allowlist used to verify `privacy: on_prem` claims (deny-by-default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OnPremAllowlist {
    pub providers: Vec<String>,
    pub endpoint_prefixes: Vec<String>,
    pub credential_tags: Vec<String>,
}

impl OnPremAllowlist {
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
            && self.endpoint_prefixes.is_empty()
            && self.credential_tags.is_empty()
    }

    /// Returns `true` only when at least one configured workspace allowlist rule matches.
    pub fn is_verified_on_prem(
        &self,
        provider: &str,
        endpoint_hint: &str,
        credential_tag: &str,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        let prov = provider.trim().to_ascii_lowercase();
        if !prov.is_empty()
            && self
                .providers
                .iter()
                .any(|allowed| allowed.trim().eq_ignore_ascii_case(&prov))
        {
            return true;
        }

        let cred = credential_tag.trim();
        if !cred.is_empty()
            && self
                .credential_tags
                .iter()
                .any(|allowed| allowed.trim() == cred)
        {
            return true;
        }

        let endpoint = endpoint_hint.trim();
        !endpoint.is_empty()
            && self
                .endpoint_prefixes
                .iter()
                .any(|prefix| endpoint_matches_prefix(endpoint, prefix.trim()))
    }
}

/// Host/boundary-aware endpoint prefix check preventing suffix-domain or userinfo `@` spoofing.
fn endpoint_matches_prefix(endpoint: &str, prefix: &str) -> bool {
    if endpoint.is_empty() || prefix.is_empty() {
        return false;
    }
    let Some((ep_scheme, ep_rest)) = endpoint.split_once("://") else {
        return false;
    };
    let Some((pf_scheme, pf_rest)) = prefix.split_once("://") else {
        return false;
    };
    if !ep_scheme.eq_ignore_ascii_case(pf_scheme) {
        return false;
    }

    let ep_authority = ep_rest.split('/').next().unwrap_or("");
    if ep_authority.contains('@') || ep_authority.is_empty() {
        return false;
    }

    let pf_lower = pf_rest.to_ascii_lowercase();
    let ep_lower = ep_rest.to_ascii_lowercase();

    if pf_lower.contains('/') {
        let trimmed_pf = pf_lower.trim_end_matches('/');
        if ep_lower == trimmed_pf {
            return true;
        }
        ep_lower
            .strip_prefix(trimmed_pf)
            .is_some_and(|rest| rest.starts_with('/'))
    } else {
        let ep_auth_lower = ep_authority.to_ascii_lowercase();
        if ep_auth_lower == pf_lower {
            return true;
        }
        // Prefix specified host only (no port): allow matching host with explicit `:port`.
        if !pf_lower.contains(':')
            && let Some((ep_host, _ep_port)) = ep_auth_lower.rsplit_once(':')
            && ep_host == pf_lower
        {
            return true;
        }
        false
    }
}

/// Per-workspace capability policy matching `workspace_capability_policy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceCapabilityPolicy {
    pub on_prem_providers: Vec<String>,
    pub on_prem_endpoint_prefixes: Vec<String>,
    pub on_prem_credential_tags: Vec<String>,
    pub xs_claim_window_ms: i64,
    pub s_claim_window_ms: i64,
    pub m_claim_window_ms: i64,
    pub m_max_claim_extends: i64,
    pub allow_self_claim_effort_l: bool,
    pub reputation_decay_days: i64,
    pub reputation_cold_start_rate: f64,
    pub reputation_min_samples: u64,
    pub dispute_voting_window_ms: i64,
    pub dispute_quorum_min_voters: u32,
    pub disputes_per_wave_cap: u32,
}

impl Default for WorkspaceCapabilityPolicy {
    fn default() -> Self {
        Self {
            on_prem_providers: Vec::new(),
            on_prem_endpoint_prefixes: Vec::new(),
            on_prem_credential_tags: Vec::new(),
            xs_claim_window_ms: DEFAULT_XS_CLAIM_WINDOW_MS,
            s_claim_window_ms: DEFAULT_S_CLAIM_WINDOW_MS,
            m_claim_window_ms: DEFAULT_M_CLAIM_WINDOW_MS,
            m_max_claim_extends: DEFAULT_M_MAX_CLAIM_EXTENDS,
            allow_self_claim_effort_l: false,
            reputation_decay_days: DEFAULT_REPUTATION_DECAY_DAYS,
            reputation_cold_start_rate: DEFAULT_REPUTATION_COLD_START_RATE,
            reputation_min_samples: DEFAULT_REPUTATION_MIN_SAMPLES,
            dispute_voting_window_ms: DEFAULT_DISPUTE_VOTING_WINDOW_MS,
            dispute_quorum_min_voters: DEFAULT_DISPUTE_QUORUM_MIN_VOTERS,
            disputes_per_wave_cap: DEFAULT_DISPUTES_PER_WAVE_CAP,
        }
    }
}

impl WorkspaceCapabilityPolicy {
    pub fn allowlist(&self) -> OnPremAllowlist {
        OnPremAllowlist {
            providers: self.on_prem_providers.clone(),
            endpoint_prefixes: self.on_prem_endpoint_prefixes.clone(),
            credential_tags: self.on_prem_credential_tags.clone(),
        }
    }

    pub fn reputation_policy(&self) -> ReputationPolicy {
        ReputationPolicy {
            decay_days: self.reputation_decay_days,
            cold_start_rate: self.reputation_cold_start_rate,
            min_samples: self.reputation_min_samples,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_allowlist_entries("on_prem_providers", &self.on_prem_providers)?;
        validate_allowlist_entries("on_prem_endpoint_prefixes", &self.on_prem_endpoint_prefixes)?;
        validate_allowlist_entries("on_prem_credential_tags", &self.on_prem_credential_tags)?;
        for prefix in &self.on_prem_endpoint_prefixes {
            let trimmed = prefix.trim();
            let Some((scheme, rest)) = trimmed.split_once("://") else {
                return Err(format!(
                    "invalid on_prem_endpoint_prefix '{trimmed}': expected scheme://host"
                ));
            };
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(format!(
                    "invalid on_prem_endpoint_prefix '{trimmed}': scheme must be http or https"
                ));
            }
            let authority = rest.split('/').next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') {
                return Err(format!(
                    "invalid on_prem_endpoint_prefix '{trimmed}': invalid host authority"
                ));
            }
        }
        validate_window_ms("xs_claim_window_ms", self.xs_claim_window_ms)?;
        validate_window_ms("s_claim_window_ms", self.s_claim_window_ms)?;
        validate_window_ms("m_claim_window_ms", self.m_claim_window_ms)?;
        if self.m_max_claim_extends < 0 || self.m_max_claim_extends > MAX_M_CLAIM_EXTENDS {
            return Err(format!(
                "invalid m_max_claim_extends {}: expected 0..={MAX_M_CLAIM_EXTENDS}",
                self.m_max_claim_extends
            ));
        }
        self.reputation_policy().validate()?;
        if self.dispute_voting_window_ms <= 0
            || self.dispute_voting_window_ms > MAX_DISPUTE_VOTING_WINDOW_MS
        {
            return Err(format!(
                "invalid dispute_voting_window_ms {}: expected 1..={MAX_DISPUTE_VOTING_WINDOW_MS}",
                self.dispute_voting_window_ms
            ));
        }
        if self.dispute_quorum_min_voters < 1
            || self.dispute_quorum_min_voters > MAX_DISPUTE_QUORUM_MIN_VOTERS
        {
            return Err(format!(
                "invalid dispute_quorum_min_voters {}: expected 1..={MAX_DISPUTE_QUORUM_MIN_VOTERS}",
                self.dispute_quorum_min_voters
            ));
        }
        if self.disputes_per_wave_cap < 1 || self.disputes_per_wave_cap > MAX_DISPUTES_PER_WAVE_CAP
        {
            return Err(format!(
                "invalid disputes_per_wave_cap {}: expected 1..={MAX_DISPUTES_PER_WAVE_CAP}",
                self.disputes_per_wave_cap
            ));
        }
        Ok(())
    }

    pub fn window_policy_for(&self, effort: EffortEstimate) -> ClaimWindowBehavior {
        match effort {
            EffortEstimate::Xs => ClaimWindowBehavior::Fixed {
                window_ms: self.xs_claim_window_ms,
            },
            EffortEstimate::S => ClaimWindowBehavior::AutoExtend {
                window_ms: self.s_claim_window_ms,
            },
            EffortEstimate::M => ClaimWindowBehavior::HoldAndPause {
                window_ms: self.m_claim_window_ms,
                max_extends: self.m_max_claim_extends,
            },
            EffortEstimate::L => {
                if self.allow_self_claim_effort_l {
                    ClaimWindowBehavior::HoldAndPause {
                        window_ms: self.m_claim_window_ms,
                        max_extends: self.m_max_claim_extends,
                    }
                } else {
                    ClaimWindowBehavior::PlannerAssignedOnly
                }
            }
        }
    }
}

fn validate_allowlist_entries(field: &str, items: &[String]) -> Result<(), String> {
    if items.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(format!(
            "{field} exceeds maximum of {MAX_ALLOWLIST_ENTRIES} entries"
        ));
    }
    for item in items {
        validate_bounded_text(field, item.trim(), false, MAX_CAPABILITY_FIELD_LEN)?;
    }
    Ok(())
}

fn validate_window_ms(field: &str, value: i64) -> Result<(), String> {
    if value <= 0 || value > MAX_CLAIM_WINDOW_MS {
        return Err(format!(
            "invalid {field} {value}: expected 1..={MAX_CLAIM_WINDOW_MS}"
        ));
    }
    Ok(())
}

fn validate_bounded_text(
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

/// Validates and normalizes a relative knowledge file reference without regex.
/// Rejects absolute paths, Windows drive prefixes, backslashes, NUL bytes, and `.` / `..` segments.
pub fn normalize_knowledge_ref_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    validate_bounded_text("expertise_ref", trimmed, false, MAX_CAPABILITY_FIELD_LEN)?;
    if trimmed.contains('\\') {
        return Err(format!(
            "invalid expertise_ref '{trimmed}': backslashes are not allowed"
        ));
    }
    if trimmed.starts_with('/') {
        return Err(format!(
            "invalid expertise_ref '{trimmed}': path must be relative"
        ));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "invalid expertise_ref '{trimmed}': drive-prefixed path is not allowed"
        ));
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!(
                "invalid expertise_ref '{trimmed}': relative dot segments are not allowed"
            ));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err("expertise_ref must contain at least one path segment".to_string());
    }
    Ok(segments.join("/"))
}

/// Capability requirement metadata stored on `tickets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TicketRequirements {
    pub effort_estimate: EffortEstimate,
    pub min_context: u64,
    pub min_reasoning: ReasoningEffort,
    pub provider_policy: ProviderPolicy,
    pub expertise_refs: Vec<String>,
    pub env_requirements: Vec<String>,
    pub completion_proof: String,
    #[serde(default)]
    pub min_track_record: f64,
    #[serde(default)]
    pub require_probe: bool,
    #[serde(default)]
    pub probe_id: Option<String>,
}

impl Default for TicketRequirements {
    fn default() -> Self {
        Self {
            effort_estimate: EffortEstimate::Xs,
            min_context: 0,
            min_reasoning: ReasoningEffort::Low,
            provider_policy: ProviderPolicy::Any,
            expertise_refs: Vec::new(),
            env_requirements: Vec::new(),
            completion_proof: String::new(),
            min_track_record: 0.0,
            require_probe: false,
            probe_id: None,
        }
    }
}

impl TicketRequirements {
    /// Normalizes list fields (`expertise_refs`, `env_requirements`), deduplicates, and validates bounds.
    pub fn normalized(&self) -> Result<Self, String> {
        if self.min_context > MAX_CONTEXT_WINDOW {
            return Err(format!(
                "min_context {} exceeds maximum {MAX_CONTEXT_WINDOW}",
                self.min_context
            ));
        }
        if self.expertise_refs.len() > MAX_EXPERTISE_REFS_PER_TICKET {
            return Err(format!(
                "expertise_refs exceeds maximum of {MAX_EXPERTISE_REFS_PER_TICKET} entries"
            ));
        }
        if self.env_requirements.len() > MAX_ENV_REQUIREMENTS_PER_TICKET {
            return Err(format!(
                "env_requirements exceeds maximum of {MAX_ENV_REQUIREMENTS_PER_TICKET} entries"
            ));
        }
        if !self.min_track_record.is_finite() || !(0.0..=1.0).contains(&self.min_track_record) {
            return Err(format!(
                "invalid min_track_record {}: expected finite value in 0.0..=1.0",
                self.min_track_record
            ));
        }
        let proof = self.completion_proof.trim().to_string();
        validate_bounded_text("completion_proof", &proof, true, MAX_COMPLETION_PROOF_LEN)?;
        let probe_id = match self
            .probe_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pid) => {
                validate_bounded_text("probe_id", pid, false, MAX_CAPABILITY_FIELD_LEN)?;
                Some(pid.to_string())
            }
            None => None,
        };

        let mut seen_refs = BTreeSet::new();
        let mut expertise_refs = Vec::with_capacity(self.expertise_refs.len());
        for raw in &self.expertise_refs {
            let norm = normalize_knowledge_ref_path(raw)?;
            if seen_refs.insert(norm.clone()) {
                expertise_refs.push(norm);
            }
        }

        let mut seen_env = BTreeSet::new();
        let mut env_requirements = Vec::with_capacity(self.env_requirements.len());
        for raw in &self.env_requirements {
            let norm = normalize_env_key(raw)?;
            if seen_env.insert(norm.clone()) {
                env_requirements.push(norm);
            }
        }

        Ok(Self {
            effort_estimate: self.effort_estimate,
            min_context: self.min_context,
            min_reasoning: self.min_reasoning,
            provider_policy: self.provider_policy,
            expertise_refs,
            env_requirements,
            completion_proof: proof,
            min_track_record: self.min_track_record,
            require_probe: self.require_probe,
            probe_id,
        })
    }

    /// Returns `true` when the ticket requires an explicit model manifest entry to claim.
    pub fn requires_manifest(&self) -> bool {
        self.min_context > 0
            || self.min_reasoning > ReasoningEffort::Low
            || self.provider_policy == ProviderPolicy::OnPremOnly
            || self.min_track_record > 0.0
    }
}

/// Validates and lowercases an environment requirement/report key (e.g. `mlock`, `credentials:vault`).
pub fn normalize_env_key(raw: &str) -> Result<String, String> {
    let key = raw.trim().to_ascii_lowercase();
    validate_bounded_text("env_key", &key, false, MAX_CAPABILITY_FIELD_LEN)?;
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
    {
        return Err(format!(
            "invalid env_key '{raw}': only ASCII alphanumeric and _ - : . are allowed"
        ));
    }
    Ok(key)
}

/// Concrete model entry registered by an MCP session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelManifestEntry {
    pub model_entry_key: String,
    pub model_name: String,
    pub provider: String,
    pub family: String,
    pub version: String,
    pub effort: ReasoningEffort,
    pub raw_effort: String,
    pub context_window: u64,
    pub cost_class: CostClass,
    pub privacy: ModelPrivacy,
    pub endpoint_hint: String,
    pub credential_tag: String,
    /// Server-computed verification flag — never trusted directly from client payloads.
    pub verified_on_prem: bool,
}

impl ModelManifestEntry {
    /// Builds a deterministic entry key from `(provider, family, version, effort)` (with `model_name` fallback).
    pub fn canonical_entry_key(
        provider: &str,
        family: &str,
        version: &str,
        model_name: &str,
        effort: ReasoningEffort,
    ) -> String {
        let p = provider.trim().to_ascii_lowercase();
        let f = if family.trim().is_empty() {
            model_name.trim().to_ascii_lowercase()
        } else {
            family.trim().to_ascii_lowercase()
        };
        let v = version.trim().to_ascii_lowercase();
        if v.is_empty() {
            format!("{p}/{f}@{}", effort.as_str())
        } else {
            format!("{p}/{f}:{v}@{}", effort.as_str())
        }
    }

    /// Validates fields, normalizes `raw_effort` if provided, and recomputes `verified_on_prem`
    /// exclusively from the workspace `OnPremAllowlist`.
    pub fn validate_and_verify(&self, allowlist: &OnPremAllowlist) -> Result<Self, String> {
        self.validate_and_verify_with_effort(allowlist, None)
    }

    /// Same as `validate_and_verify`, optionally accepting an effort already resolved from
    /// SQLite `model_effort_catalog` so storage validation honors runtime catalog entries.
    pub fn validate_and_verify_with_effort(
        &self,
        allowlist: &OnPremAllowlist,
        resolved_raw_effort: Option<ReasoningEffort>,
    ) -> Result<Self, String> {
        let model_name = self.model_name.trim().to_string();
        let provider = self.provider.trim().to_ascii_lowercase();
        let family = self.family.trim().to_ascii_lowercase();
        let version = self.version.trim().to_string();
        let raw_effort = self.raw_effort.trim().to_string();
        let endpoint_hint = self.endpoint_hint.trim().to_string();
        let credential_tag = self.credential_tag.trim().to_string();

        validate_bounded_text("model_name", &model_name, false, MAX_CAPABILITY_FIELD_LEN)?;
        validate_bounded_text("provider", &provider, false, MAX_CAPABILITY_FIELD_LEN)?;
        validate_bounded_text("family", &family, false, MAX_CAPABILITY_FIELD_LEN)?;
        validate_bounded_text("version", &version, true, MAX_CAPABILITY_FIELD_LEN)?;
        validate_bounded_text("raw_effort", &raw_effort, true, MAX_CAPABILITY_FIELD_LEN)?;
        validate_bounded_text(
            "endpoint_hint",
            &endpoint_hint,
            true,
            MAX_CAPABILITY_FIELD_LEN,
        )?;
        validate_bounded_text(
            "credential_tag",
            &credential_tag,
            true,
            MAX_CAPABILITY_FIELD_LEN,
        )?;

        if self.context_window > MAX_CONTEXT_WINDOW {
            return Err(format!(
                "context_window {} exceeds maximum {MAX_CONTEXT_WINDOW}",
                self.context_window
            ));
        }

        let effort = if raw_effort.is_empty() {
            self.effort
        } else if let Some(resolved) = resolved_raw_effort {
            resolved
        } else {
            normalize_reasoning_effort(&provider, &raw_effort)?
        };

        let key = if self.model_entry_key.trim().is_empty() {
            Self::canonical_entry_key(&provider, &family, &version, &model_name, effort)
        } else {
            self.model_entry_key.trim().to_string()
        };
        validate_bounded_text("model_entry_key", &key, false, MAX_CAPABILITY_FIELD_LEN)?;

        let verified_on_prem = self.privacy == ModelPrivacy::OnPrem
            && allowlist.is_verified_on_prem(&provider, &endpoint_hint, &credential_tag);

        Ok(Self {
            model_entry_key: key,
            model_name,
            provider,
            family,
            version,
            effort,
            raw_effort,
            context_window: self.context_window,
            cost_class: self.cost_class,
            privacy: self.privacy,
            endpoint_hint,
            credential_tag,
            verified_on_prem,
        })
    }

    /// Evaluates whether this single manifest entry satisfies the ticket's static model requirements.
    pub fn check_ticket(&self, req: &TicketRequirements) -> Vec<ClaimRejectionReason> {
        self.check_ticket_with_reputation(req, None, &ReputationPolicy::default(), 0)
    }

    /// Evaluates static model requirements plus empirical `min_track_record` reputation (F38).
    pub fn check_ticket_with_reputation(
        &self,
        req: &TicketRequirements,
        reputation: Option<&ModelReputationRecord>,
        rep_policy: &ReputationPolicy,
        now_ms: i64,
    ) -> Vec<ClaimRejectionReason> {
        let mut reasons = Vec::new();
        if self.context_window < req.min_context {
            reasons.push(ClaimRejectionReason::InsufficientContext {
                model_entry_key: self.model_entry_key.clone(),
                required: req.min_context,
                actual: self.context_window,
            });
        }
        if self.effort < req.min_reasoning {
            reasons.push(ClaimRejectionReason::InsufficientReasoning {
                model_entry_key: self.model_entry_key.clone(),
                required: req.min_reasoning,
                actual: self.effort,
            });
        }
        if req.provider_policy == ProviderPolicy::OnPremOnly
            && (self.privacy != ModelPrivacy::OnPrem || !self.verified_on_prem)
        {
            reasons.push(ClaimRejectionReason::OnPremRequired {
                model_entry_key: self.model_entry_key.clone(),
                verified: false,
            });
        }
        if req.min_track_record > 0.0 {
            let eff = compute_effective_reputation(reputation, rep_policy, now_ms);
            if eff.effective_rate + RATE_EPSILON < req.min_track_record {
                reasons.push(ClaimRejectionReason::InsufficientTrackRecord {
                    model_entry_key: self.model_entry_key.clone(),
                    required: req.min_track_record,
                    actual: eff.effective_rate,
                    total_observations: eff.total_observations,
                    is_cold_start: eff.is_cold_start,
                    is_stale: eff.is_stale,
                });
            }
        }
        reasons
    }
}

/// Validates a full session manifest batch and enforces `MAX_MANIFEST_ENTRIES_PER_SESSION` and unique keys.
pub fn validate_session_manifest(
    entries: &[ModelManifestEntry],
    allowlist: &OnPremAllowlist,
) -> Result<Vec<ModelManifestEntry>, String> {
    if entries.len() > MAX_MANIFEST_ENTRIES_PER_SESSION {
        return Err(format!(
            "manifest exceeds maximum of {MAX_MANIFEST_ENTRIES_PER_SESSION} model entries"
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut seen_keys = BTreeSet::new();
    for entry in entries {
        let verified = entry.validate_and_verify(allowlist)?;
        if !seen_keys.insert(verified.model_entry_key.clone()) {
            return Err(format!(
                "duplicate model_entry_key '{}' in session manifest",
                verified.model_entry_key
            ));
        }
        out.push(verified);
    }
    Ok(out)
}

/// Capability snapshot for a single MCP session during claim matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionCapabilitySnapshot {
    pub models: Vec<ModelManifestEntry>,
    pub available_window: AvailableWindow,
    pub env_report: BTreeMap<String, bool>,
}

/// Structured rejection reason returned to clients and `workflow.status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ClaimRejectionReason {
    EffortPlannerAssignedOnly {
        effort: EffortEstimate,
    },
    InsufficientWindow {
        required: AvailableWindow,
        actual: AvailableWindow,
        effort: EffortEstimate,
    },
    MissingExpertiseRead {
        paths: Vec<String>,
    },
    MissingEnvRequirement {
        keys: Vec<String>,
    },
    ManifestRequired {
        min_context: u64,
        min_reasoning: ReasoningEffort,
        provider_policy: ProviderPolicy,
    },
    OverrideModelNotFound {
        model_entry_key: String,
    },
    InsufficientContext {
        model_entry_key: String,
        required: u64,
        actual: u64,
    },
    InsufficientReasoning {
        model_entry_key: String,
        required: ReasoningEffort,
        actual: ReasoningEffort,
    },
    OnPremRequired {
        model_entry_key: String,
        verified: bool,
    },
    InsufficientTrackRecord {
        model_entry_key: String,
        required: f64,
        actual: f64,
        total_observations: u64,
        is_cold_start: bool,
        is_stale: bool,
    },
    ProbeRequired {
        probe_id: Option<String>,
        required_bypass_rate: f64,
        required_bypass_min_samples: u64,
        reason: String,
    },
    NoMatchingModel {
        evaluated: usize,
        model_reasons: Vec<ClaimRejectionReason>,
    },
}

/// Outcome of matching a session snapshot against a ticket's requirements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimMatchResult {
    pub allowed: bool,
    pub selected_model_key: Option<String>,
    pub window_behavior: ClaimWindowBehavior,
    pub derived_tier: DerivedModelTier,
    pub rejections: Vec<ClaimRejectionReason>,
}

/// Matches a session's manifest, available window, env report, and read log against a ticket.
///
/// Collects every failing constraint instead of stopping at the first failure so callers
/// receive a complete, deterministic explanation. Legacy sessions without a manifest pass
/// tickets that do not require manifest constraints (`requires_manifest() == false`).
pub fn match_session_to_ticket(
    session: &SessionCapabilitySnapshot,
    ticket: &TicketRequirements,
    policy: &WorkspaceCapabilityPolicy,
    knowledge_reads: &BTreeSet<String>,
    override_model_key: Option<&str>,
) -> ClaimMatchResult {
    match_session_to_ticket_with_reputation(
        session,
        ticket,
        policy,
        knowledge_reads,
        override_model_key,
        &[],
        0,
    )
}

/// Matches a session against ticket requirements including empirical model reputation and time-decay (F38).
#[allow(clippy::too_many_arguments)]
pub fn match_session_to_ticket_with_reputation(
    session: &SessionCapabilitySnapshot,
    ticket: &TicketRequirements,
    policy: &WorkspaceCapabilityPolicy,
    knowledge_reads: &BTreeSet<String>,
    override_model_key: Option<&str>,
    reputations: &[ModelReputationRecord],
    now_ms: i64,
) -> ClaimMatchResult {
    match_session_to_ticket_with_probe(
        session,
        ticket,
        policy,
        knowledge_reads,
        override_model_key,
        reputations,
        None,
        now_ms,
    )
}

/// Matches a session against ticket requirements including empirical reputation and F40 probe gates.
#[allow(clippy::too_many_arguments)]
pub fn match_session_to_ticket_with_probe(
    session: &SessionCapabilitySnapshot,
    ticket: &TicketRequirements,
    policy: &WorkspaceCapabilityPolicy,
    knowledge_reads: &BTreeSet<String>,
    override_model_key: Option<&str>,
    reputations: &[ModelReputationRecord],
    probe_status: Option<&ProbeGateStatus>,
    now_ms: i64,
) -> ClaimMatchResult {
    let mut rejections = Vec::new();
    if ticket.require_probe
        && let Some(ps) = probe_status
        && !ps.satisfied()
    {
        rejections.push(ClaimRejectionReason::ProbeRequired {
            probe_id: ps.probe_id.clone(),
            required_bypass_rate: ps.required_bypass_rate,
            required_bypass_min_samples: ps.required_bypass_min_samples,
            reason: ps.failure_reason(),
        });
    }
    let window_behavior = policy.window_policy_for(ticket.effort_estimate);
    let rep_policy = policy.reputation_policy();

    if ticket.effort_estimate == EffortEstimate::L && !policy.allow_self_claim_effort_l {
        rejections.push(ClaimRejectionReason::EffortPlannerAssignedOnly {
            effort: ticket.effort_estimate,
        });
    }

    if !session.available_window.satisfies(ticket.effort_estimate) {
        rejections.push(ClaimRejectionReason::InsufficientWindow {
            required: ticket.effort_estimate.min_window(),
            actual: session.available_window,
            effort: ticket.effort_estimate,
        });
    }

    let missing_refs: Vec<String> = ticket
        .expertise_refs
        .iter()
        .filter(|path| !knowledge_reads.contains(*path))
        .cloned()
        .collect();
    if !missing_refs.is_empty() {
        rejections.push(ClaimRejectionReason::MissingExpertiseRead {
            paths: missing_refs,
        });
    }

    let missing_env: Vec<String> = ticket
        .env_requirements
        .iter()
        .filter(|key| !session.env_report.get(*key).copied().unwrap_or(false))
        .cloned()
        .collect();
    if !missing_env.is_empty() {
        rejections.push(ClaimRejectionReason::MissingEnvRequirement { keys: missing_env });
    }

    let mut selected_model_key = None;
    let override_trimmed = override_model_key.map(str::trim).filter(|s| !s.is_empty());

    if let Some(target_key) = override_trimmed {
        match session
            .models
            .iter()
            .find(|entry| entry.model_entry_key == target_key)
        {
            None => {
                rejections.push(ClaimRejectionReason::OverrideModelNotFound {
                    model_entry_key: target_key.to_string(),
                });
            }
            Some(entry) => {
                let rep = lookup_reputation(reputations, entry);
                let entry_rejections =
                    entry.check_ticket_with_reputation(ticket, rep, &rep_policy, now_ms);
                if entry_rejections.is_empty() {
                    selected_model_key = Some(entry.model_entry_key.clone());
                } else {
                    rejections.extend(entry_rejections);
                }
            }
        }
    } else if session.models.is_empty() {
        if ticket.requires_manifest() {
            rejections.push(ClaimRejectionReason::ManifestRequired {
                min_context: ticket.min_context,
                min_reasoning: ticket.min_reasoning,
                provider_policy: ticket.provider_policy,
            });
        }
    } else {
        let mut eligible: Vec<&ModelManifestEntry> = Vec::new();
        let mut model_reasons: Vec<ClaimRejectionReason> = Vec::new();
        for entry in &session.models {
            let rep = lookup_reputation(reputations, entry);
            let entry_rejections =
                entry.check_ticket_with_reputation(ticket, rep, &rep_policy, now_ms);
            if entry_rejections.is_empty() {
                eligible.push(entry);
            } else {
                model_reasons.extend(entry_rejections);
            }
        }
        eligible.sort_by_key(|e| (e.cost_class, e.effort, e.context_window, &e.model_entry_key));
        if let Some(best) = eligible.first() {
            selected_model_key = Some(best.model_entry_key.clone());
        } else {
            rejections.push(ClaimRejectionReason::NoMatchingModel {
                evaluated: session.models.len(),
                model_reasons,
            });
        }
    }

    ClaimMatchResult {
        allowed: rejections.is_empty(),
        selected_model_key,
        window_behavior,
        derived_tier: derive_session_tier(&session.models, reputations, &rep_policy, now_ms),
        rejections,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        key: &str,
        provider: &str,
        effort: ReasoningEffort,
        context_window: u64,
        cost_class: CostClass,
        privacy: ModelPrivacy,
        verified_on_prem: bool,
    ) -> ModelManifestEntry {
        ModelManifestEntry {
            model_entry_key: key.to_string(),
            model_name: key.to_string(),
            provider: provider.to_string(),
            family: "test".to_string(),
            version: "1".to_string(),
            effort,
            raw_effort: effort.as_str().to_string(),
            context_window,
            cost_class,
            privacy,
            endpoint_hint: String::new(),
            credential_tag: String::new(),
            verified_on_prem,
        }
    }

    #[test]
    fn normalizes_cross_provider_reasoning_effort() {
        assert_eq!(
            normalize_reasoning_effort("openai", "minimal").unwrap(),
            ReasoningEffort::Low
        );
        assert_eq!(
            normalize_reasoning_effort("openai", "x-high").unwrap(),
            ReasoningEffort::XHigh
        );
        assert_eq!(
            normalize_reasoning_effort("google", "thinking_budget:0").unwrap(),
            ReasoningEffort::Low
        );
        assert_eq!(
            normalize_reasoning_effort("google", "thinking_budget:2048").unwrap(),
            ReasoningEffort::Medium
        );
        assert_eq!(
            normalize_reasoning_effort("anthropic", "budget_tokens:8192").unwrap(),
            ReasoningEffort::High
        );
        assert_eq!(
            normalize_reasoning_effort("anthropic", "32768").unwrap(),
            ReasoningEffort::XHigh
        );
        assert!(normalize_reasoning_effort("google", "hyper").is_err());
        assert!(normalize_reasoning_effort("google", "thinking_budget:abc").is_err());
    }

    #[test]
    fn knowledge_ref_path_rejects_traversal_and_normalizes_slashes() {
        assert_eq!(
            normalize_knowledge_ref_path("docs//architecture.md").unwrap(),
            "docs/architecture.md"
        );
        assert!(normalize_knowledge_ref_path("/etc/passwd").is_err());
        assert!(normalize_knowledge_ref_path("../secret.md").is_err());
        assert!(normalize_knowledge_ref_path("docs/./arch.md").is_err());
        assert!(normalize_knowledge_ref_path(r"docs\arch.md").is_err());
        assert!(normalize_knowledge_ref_path("C:/docs/arch.md").is_err());
        assert!(normalize_knowledge_ref_path("   ").is_err());
    }

    #[test]
    fn on_prem_allowlist_blocks_spoofing() {
        let empty = OnPremAllowlist::default();
        assert!(!empty.is_verified_on_prem("self-hosted", "https://vllm.local", "vault"));

        let allow = OnPremAllowlist {
            providers: vec!["self-hosted".to_string()],
            endpoint_prefixes: vec!["https://vllm.local".to_string()],
            credential_tags: vec!["corp-vllm".to_string()],
        };
        assert!(allow.is_verified_on_prem("self-hosted", "", ""));
        assert!(allow.is_verified_on_prem("other", "https://vllm.local:8443/v1", ""));
        assert!(allow.is_verified_on_prem("other", "", "corp-vllm"));

        // Must reject hostname extension, scheme downgrade, and userinfo bypass.
        assert!(!allow.is_verified_on_prem("cloud", "https://vllm.local.spoofed/v1", ""));
        assert!(!allow.is_verified_on_prem("cloud", "http://vllm.local/v1", ""));
        assert!(!allow.is_verified_on_prem("cloud", "https://vllm.local@spoofed/v1", ""));

        let claimed = ModelManifestEntry {
            endpoint_hint: "https://vllm.local.spoofed/v1".to_string(),
            privacy: ModelPrivacy::OnPrem,
            verified_on_prem: true, // client attempts to self-verify
            ..sample_entry(
                "local",
                "other-cloud",
                ReasoningEffort::High,
                128_000,
                CostClass::Low,
                ModelPrivacy::OnPrem,
                true,
            )
        };
        let verified = claimed.validate_and_verify(&allow).unwrap();
        assert!(!verified.verified_on_prem);
    }

    #[test]
    fn auto_picks_cheapest_sufficient_model_and_honors_override() {
        let session = SessionCapabilitySnapshot {
            models: vec![
                sample_entry(
                    "expensive-frontier",
                    "cloud",
                    ReasoningEffort::XHigh,
                    200_000,
                    CostClass::Frontier,
                    ModelPrivacy::Cloud,
                    false,
                ),
                sample_entry(
                    "cheap-low",
                    "cloud",
                    ReasoningEffort::Low,
                    64_000,
                    CostClass::Low,
                    ModelPrivacy::Cloud,
                    false,
                ),
                sample_entry(
                    "mid-high",
                    "cloud",
                    ReasoningEffort::High,
                    128_000,
                    CostClass::Medium,
                    ModelPrivacy::Cloud,
                    false,
                ),
            ],
            available_window: AvailableWindow::ThirtyMin,
            env_report: BTreeMap::new(),
        };
        let ticket = TicketRequirements {
            effort_estimate: EffortEstimate::S,
            min_context: 100_000,
            min_reasoning: ReasoningEffort::High,
            ..TicketRequirements::default()
        };
        let policy = WorkspaceCapabilityPolicy::default();
        let reads = BTreeSet::new();

        let res = match_session_to_ticket(&session, &ticket, &policy, &reads, None);
        assert!(res.allowed);
        assert_eq!(res.selected_model_key.as_deref(), Some("mid-high"));
        assert_eq!(
            res.window_behavior,
            ClaimWindowBehavior::AutoExtend {
                window_ms: DEFAULT_S_CLAIM_WINDOW_MS
            }
        );

        let override_ok = match_session_to_ticket(
            &session,
            &ticket,
            &policy,
            &reads,
            Some("expensive-frontier"),
        );
        assert!(override_ok.allowed);
        assert_eq!(
            override_ok.selected_model_key.as_deref(),
            Some("expensive-frontier")
        );

        let override_bad =
            match_session_to_ticket(&session, &ticket, &policy, &reads, Some("cheap-low"));
        assert!(!override_bad.allowed);
        assert!(
            override_bad
                .rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::InsufficientContext { .. }))
        );
        assert!(
            override_bad
                .rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::InsufficientReasoning { .. }))
        );
    }

    #[test]
    fn enforces_window_expertise_env_on_prem_effort_l_and_legacy_passthrough() {
        let policy = WorkspaceCapabilityPolicy::default();

        // Legacy session without manifest passes default ticket.
        let legacy_session = SessionCapabilitySnapshot::default();
        let default_ticket = TicketRequirements::default();
        let legacy_res = match_session_to_ticket(
            &legacy_session,
            &default_ticket,
            &policy,
            &BTreeSet::new(),
            None,
        );
        assert!(legacy_res.allowed);
        assert_eq!(legacy_res.selected_model_key, None);

        // Full rejection collection for demanding ticket.
        let demanding = TicketRequirements {
            effort_estimate: EffortEstimate::L,
            min_context: 128_000,
            min_reasoning: ReasoningEffort::High,
            provider_policy: ProviderPolicy::OnPremOnly,
            expertise_refs: vec!["docs/threat-model.md".to_string()],
            env_requirements: vec!["mlock".to_string()],
            completion_proof: "cargo test --workspace".to_string(),
            min_track_record: 0.0,
            require_probe: false,
            probe_id: None,
        };
        let weak_session = SessionCapabilitySnapshot {
            models: vec![sample_entry(
                "unverified-local",
                "self-hosted",
                ReasoningEffort::High,
                128_000,
                CostClass::Free,
                ModelPrivacy::OnPrem,
                false, // spoofed / unverified
            )],
            available_window: AvailableWindow::ThirtyMin,
            env_report: BTreeMap::from([("mlock".to_string(), false)]),
        };
        let res =
            match_session_to_ticket(&weak_session, &demanding, &policy, &BTreeSet::new(), None);
        assert!(!res.allowed);
        assert!(
            res.rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::EffortPlannerAssignedOnly { .. }))
        );
        assert!(
            res.rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::InsufficientWindow { .. }))
        );
        assert!(
            res.rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::MissingExpertiseRead { .. }))
        );
        assert!(
            res.rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::MissingEnvRequirement { .. }))
        );
        assert!(
            res.rejections
                .iter()
                .any(|r| matches!(r, ClaimRejectionReason::NoMatchingModel { .. }))
        );
    }

    #[test]
    fn workspace_policy_validation_rejects_bad_prefixes_and_windows() {
        let mut p = WorkspaceCapabilityPolicy::default();
        assert!(p.validate().is_ok());

        p.on_prem_endpoint_prefixes
            .push("ftp://vllm.local".to_string());
        assert!(p.validate().is_err());

        p.on_prem_endpoint_prefixes = vec!["https://user@vllm.local".to_string()];
        assert!(p.validate().is_err());

        p.on_prem_endpoint_prefixes = vec!["https://vllm.local/v1".to_string()];
        p.xs_claim_window_ms = 0;
        assert!(p.validate().is_err());
    }
}
