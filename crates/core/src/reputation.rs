//! Empirical model reputation engine, conservative cold-start, time-decay, and
//! anti-tier-inflation derivation (F38).
//!
//! Pure domain rules (no I/O, no regex) so acceptance rates, version-bump isolation,
//! stale decay, and claim-time `min_track_record` checks stay deterministic and easy to test.
//! Operational defaults mirror `workspace_capability_policy` SQLite defaults (`audit.md §2.2`).

use serde::{Deserialize, Serialize};

use crate::capability::{DerivedModelTier, ModelManifestEntry, ReasoningEffort};

/// Fallback staleness threshold (days) before reputation decays toward `cold_start_rate`.
pub const DEFAULT_REPUTATION_DECAY_DAYS: i64 = 30;
/// Upper bound on configured `reputation_decay_days` (10 years).
pub const MAX_REPUTATION_DECAY_DAYS: i64 = 3_650;
/// Fallback conservative prior rate for cold-start or stale models.
pub const DEFAULT_REPUTATION_COLD_START_RATE: f64 = 0.5;
/// Fallback minimum observation count before full empirical weight applies.
pub const DEFAULT_REPUTATION_MIN_SAMPLES: u64 = 3;
/// Milliseconds in one 24-hour day.
pub const MS_PER_DAY: i64 = 86_400_000;

/// Minimum empirical acceptance rate required to derive `standard` tier.
pub const DEFAULT_DERIVED_STANDARD_RATE: f64 = 0.65;
/// Minimum non-stale observations required to derive `standard` tier.
pub const DEFAULT_DERIVED_STANDARD_MIN_SAMPLES: u64 = 3;
/// Minimum empirical acceptance rate required to derive `frontier` tier.
pub const DEFAULT_DERIVED_FRONTIER_RATE: f64 = 0.80;
/// Minimum non-stale observations required to derive `frontier` tier.
pub const DEFAULT_DERIVED_FRONTIER_MIN_SAMPLES: u64 = 5;

/// Comparison tolerance for floating-point acceptance-rate threshold checks.
pub const RATE_EPSILON: f64 = 1e-9;

/// Persistent identity key for model reputation (survives ephemeral `mcp_sessions`).
/// Keeping `version` inside the key isolates model version bumps cleanly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModelReputationKey {
    pub provider: String,
    pub family: String,
    pub version: String,
    pub effort: ReasoningEffort,
}

impl ModelReputationKey {
    pub fn normalized(&self) -> Self {
        Self {
            provider: self.provider.trim().to_ascii_lowercase(),
            family: self.family.trim().to_ascii_lowercase(),
            version: self.version.trim().to_string(),
            effort: self.effort,
        }
    }

    pub fn from_manifest_entry(entry: &ModelManifestEntry) -> Self {
        Self {
            provider: entry.provider.trim().to_ascii_lowercase(),
            family: entry.family.trim().to_ascii_lowercase(),
            version: entry.version.trim().to_string(),
            effort: entry.effort,
        }
    }

    /// Parses canonical `provider/family:version@effort` or `provider/family@effort` without regex.
    pub fn parse_canonical_key(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (left, effort_raw) = trimmed.rsplit_once('@')?;
        let effort = ReasoningEffort::parse(effort_raw).ok()?;
        let (provider_raw, fam_ver) = left.split_once('/')?;
        let provider = provider_raw.trim().to_ascii_lowercase();
        if provider.is_empty() {
            return None;
        }
        let (family_raw, version_raw) = match fam_ver.split_once(':') {
            Some((f, v)) => (f, v),
            None => (fam_ver, ""),
        };
        let family = family_raw.trim().to_ascii_lowercase();
        if family.is_empty() {
            return None;
        }
        Some(Self {
            provider,
            family,
            version: version_raw.trim().to_string(),
            effort,
        })
    }

    pub fn matches_manifest_entry(&self, entry: &ModelManifestEntry) -> bool {
        self.provider.eq_ignore_ascii_case(entry.provider.trim())
            && self.family.eq_ignore_ascii_case(entry.family.trim())
            && self.version == entry.version.trim()
            && self.effort == entry.effort
    }
}

/// Workspace-configured reputation scoring parameters mirroring `workspace_capability_policy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReputationPolicy {
    pub decay_days: i64,
    pub cold_start_rate: f64,
    pub min_samples: u64,
}

impl Default for ReputationPolicy {
    fn default() -> Self {
        Self {
            decay_days: DEFAULT_REPUTATION_DECAY_DAYS,
            cold_start_rate: DEFAULT_REPUTATION_COLD_START_RATE,
            min_samples: DEFAULT_REPUTATION_MIN_SAMPLES,
        }
    }
}

impl ReputationPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.decay_days < 1 || self.decay_days > MAX_REPUTATION_DECAY_DAYS {
            return Err(format!(
                "invalid reputation_decay_days {}: expected 1..={MAX_REPUTATION_DECAY_DAYS}",
                self.decay_days
            ));
        }
        if !self.cold_start_rate.is_finite() || !(0.0..=1.0).contains(&self.cold_start_rate) {
            return Err(format!(
                "invalid reputation_cold_start_rate {}: expected finite value in 0.0..=1.0",
                self.cold_start_rate
            ));
        }
        Ok(())
    }
}

/// Discrete empirical review or governance outcome affecting a model's reputation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationOutcome {
    Completed,
    Rejected,
    DisputeLost,
}

/// Persistent reputation counters matching `model_reputation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelReputationRecord {
    pub key: ModelReputationKey,
    pub tickets_completed: u64,
    pub tickets_rejected: u64,
    pub disputes_lost: u64,
    pub acceptance_rate: f64,
    pub measured_at: i64,
}

impl ModelReputationRecord {
    pub fn empty(key: ModelReputationKey) -> Self {
        Self {
            key: key.normalized(),
            tickets_completed: 0,
            tickets_rejected: 0,
            disputes_lost: 0,
            acceptance_rate: 0.0,
            measured_at: 0,
        }
    }

    pub fn total_observations(&self) -> u64 {
        self.tickets_completed
            .saturating_add(self.tickets_rejected)
            .saturating_add(self.disputes_lost)
    }

    pub fn raw_acceptance_rate(completed: u64, rejected: u64, disputes_lost: u64) -> f64 {
        let total = completed
            .saturating_add(rejected)
            .saturating_add(disputes_lost);
        if total == 0 {
            return 0.0;
        }
        (completed as f64 / total as f64).clamp(0.0, 1.0)
    }

    /// Applies one review/dispute outcome, updates `acceptance_rate`, and stamps `measured_at`.
    pub fn apply_outcome(&mut self, outcome: ReputationOutcome, now_ms: i64) {
        match outcome {
            ReputationOutcome::Completed => {
                self.tickets_completed = self.tickets_completed.saturating_add(1);
            }
            ReputationOutcome::Rejected => {
                self.tickets_rejected = self.tickets_rejected.saturating_add(1);
            }
            ReputationOutcome::DisputeLost => {
                self.disputes_lost = self.disputes_lost.saturating_add(1);
            }
        }
        self.acceptance_rate = Self::raw_acceptance_rate(
            self.tickets_completed,
            self.tickets_rejected,
            self.disputes_lost,
        );
        self.measured_at = now_ms;
    }
}

/// Time-decayed, cold-start-adjusted reputation evaluation for claim matching and display.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveReputation {
    pub effective_rate: f64,
    pub raw_rate: f64,
    pub total_observations: u64,
    pub is_cold_start: bool,
    pub is_stale: bool,
    pub decay_factor: f64,
    pub derived_tier: DerivedModelTier,
}

/// Finds the exact `(provider, family, version, effort)` reputation entry for a manifest model.
pub fn lookup_reputation<'a>(
    reputations: &'a [ModelReputationRecord],
    entry: &ModelManifestEntry,
) -> Option<&'a ModelReputationRecord> {
    reputations
        .iter()
        .find(|rec| rec.key.matches_manifest_entry(entry))
}

/// Computes effective acceptance rate with conservative cold-start blending and stale time-decay.
///
/// - When `total_observations == 0`, returns `policy.cold_start_rate` with `is_cold_start = true`.
/// - When `0 < total_observations < policy.min_samples`, blends empirical rate with `cold_start_rate`
///   to prevent a single early success or failure from distorting routing decisions.
/// - Past `policy.decay_days` without updates (`measured_at`), rates above `cold_start_rate` decay
///   exponentially downward toward `cold_start_rate` (half-life = `decay_days`). Rates already below
///   `cold_start_rate` are never rewarded upward by inactivity.
pub fn compute_effective_reputation(
    record: Option<&ModelReputationRecord>,
    policy: &ReputationPolicy,
    now_ms: i64,
) -> EffectiveReputation {
    let prior = policy.cold_start_rate.clamp(0.0, 1.0);
    let Some(rec) = record else {
        return EffectiveReputation {
            effective_rate: prior,
            raw_rate: 0.0,
            total_observations: 0,
            is_cold_start: true,
            is_stale: false,
            decay_factor: 1.0,
            derived_tier: DerivedModelTier::Any,
        };
    };

    let total = rec.total_observations();
    if total == 0 {
        return EffectiveReputation {
            effective_rate: prior,
            raw_rate: 0.0,
            total_observations: 0,
            is_cold_start: true,
            is_stale: false,
            decay_factor: 1.0,
            derived_tier: DerivedModelTier::Any,
        };
    }

    let raw_rate = ModelReputationRecord::raw_acceptance_rate(
        rec.tickets_completed,
        rec.tickets_rejected,
        rec.disputes_lost,
    );
    let (base_rate, is_cold_start) = if policy.min_samples > 0 && total < policy.min_samples {
        let w = (total as f64) / (policy.min_samples as f64);
        (w * raw_rate + (1.0 - w) * prior, true)
    } else {
        (raw_rate, false)
    };

    let decay_days = policy.decay_days.max(1);
    let decay_window_ms = decay_days.saturating_mul(MS_PER_DAY);
    let elapsed_ms = if rec.measured_at > 0 && now_ms > rec.measured_at {
        now_ms.saturating_sub(rec.measured_at)
    } else {
        0
    };
    let is_stale = elapsed_ms > decay_window_ms;

    let (effective_rate, decay_factor) = if is_stale {
        let overtime_days =
            (elapsed_ms.saturating_sub(decay_window_ms) as f64) / (MS_PER_DAY as f64);
        let factor = 0.5_f64.powf(overtime_days / (decay_days as f64));
        // Only decay rates above the conservative prior downward; never reward poor models for idling.
        let decayed = if base_rate > prior {
            prior + (base_rate - prior) * factor
        } else {
            base_rate
        };
        (decayed.clamp(0.0, 1.0), factor)
    } else {
        (base_rate.clamp(0.0, 1.0), 1.0)
    };

    let derived_tier = derive_model_tier(rec.key.effort, total, effective_rate, is_stale);

    EffectiveReputation {
        effective_rate,
        raw_rate,
        total_observations: total,
        is_cold_start,
        is_stale,
        decay_factor,
        derived_tier,
    }
}

/// Derives an empirical display tier for one `(effort, observations, effective_rate)` tuple.
pub fn derive_model_tier(
    effort: ReasoningEffort,
    total_observations: u64,
    effective_rate: f64,
    is_stale: bool,
) -> DerivedModelTier {
    if is_stale {
        return DerivedModelTier::Any;
    }
    if effort >= ReasoningEffort::High
        && total_observations >= DEFAULT_DERIVED_FRONTIER_MIN_SAMPLES
        && effective_rate + RATE_EPSILON >= DEFAULT_DERIVED_FRONTIER_RATE
    {
        return DerivedModelTier::Frontier;
    }
    if effort >= ReasoningEffort::Medium
        && total_observations >= DEFAULT_DERIVED_STANDARD_MIN_SAMPLES
        && effective_rate + RATE_EPSILON >= DEFAULT_DERIVED_STANDARD_RATE
    {
        return DerivedModelTier::Standard;
    }
    DerivedModelTier::Any
}

/// Computes a session's highest empirically proven `DerivedModelTier` (anti-tier-inflation).
/// Self-declared `xhigh`/`frontier` models with zero or stale evidence yield `DerivedModelTier::Any`.
pub fn derive_session_tier(
    models: &[ModelManifestEntry],
    reputations: &[ModelReputationRecord],
    policy: &ReputationPolicy,
    now_ms: i64,
) -> DerivedModelTier {
    let mut best = DerivedModelTier::Any;
    for entry in models {
        let rec = lookup_reputation(reputations, entry);
        let eff = compute_effective_reputation(rec, policy, now_ms);
        match eff.derived_tier {
            DerivedModelTier::Frontier => return DerivedModelTier::Frontier,
            DerivedModelTier::Standard => best = DerivedModelTier::Standard,
            DerivedModelTier::Any => {}
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CostClass, ModelPrivacy};

    fn entry(
        provider: &str,
        family: &str,
        version: &str,
        effort: ReasoningEffort,
    ) -> ModelManifestEntry {
        ModelManifestEntry {
            model_entry_key: ModelManifestEntry::canonical_entry_key(
                provider, family, version, family, effort,
            ),
            model_name: family.to_string(),
            provider: provider.to_string(),
            family: family.to_string(),
            version: version.to_string(),
            effort,
            raw_effort: effort.as_str().to_string(),
            context_window: 128_000,
            cost_class: CostClass::Frontier,
            privacy: ModelPrivacy::Cloud,
            endpoint_hint: String::new(),
            credential_tag: String::new(),
            verified_on_prem: false,
        }
    }

    #[test]
    fn parses_canonical_keys_without_regex() {
        let k1 = ModelReputationKey::parse_canonical_key("Google/Gemini:4.0@XHigh").unwrap();
        assert_eq!(k1.provider, "google");
        assert_eq!(k1.family, "gemini");
        assert_eq!(k1.version, "4.0");
        assert_eq!(k1.effort, ReasoningEffort::XHigh);

        let k2 = ModelReputationKey::parse_canonical_key("local/hermes@high").unwrap();
        assert_eq!(k2.version, "");
        assert_eq!(k2.effort, ReasoningEffort::High);

        assert!(ModelReputationKey::parse_canonical_key("no-slash@high").is_none());
        assert!(ModelReputationKey::parse_canonical_key("google/gemini@turbo").is_none());
    }

    #[test]
    fn cold_start_blends_conservatively_and_prevents_tier_inflation() {
        let policy = ReputationPolicy::default();
        let e = entry("google", "gemini", "4", ReasoningEffort::XHigh);

        // Zero observations -> conservative prior & tier Any even if xhigh/frontier declared.
        let zero = compute_effective_reputation(None, &policy, 1_000);
        assert!(zero.is_cold_start);
        assert!(!zero.is_stale);
        assert_eq!(zero.total_observations, 0);
        assert!((zero.effective_rate - 0.5).abs() < 1e-9);
        assert_eq!(zero.derived_tier, DerivedModelTier::Any);
        assert_eq!(
            derive_session_tier(std::slice::from_ref(&e), &[], &policy, 1_000),
            DerivedModelTier::Any
        );

        // Single completed ticket blends (1/3)*1.0 + (2/3)*0.5 = 2/3, still cold-start -> tier Any.
        let mut rec = ModelReputationRecord::empty(ModelReputationKey::from_manifest_entry(&e));
        rec.apply_outcome(ReputationOutcome::Completed, 1_000);
        let one = compute_effective_reputation(Some(&rec), &policy, 2_000);
        assert!(one.is_cold_start);
        assert!((one.effective_rate - (2.0 / 3.0)).abs() < 1e-9);
        assert_eq!(one.derived_tier, DerivedModelTier::Any);

        // Reaching 3 completions promotes to Standard; 5 completions promotes to Frontier.
        rec.apply_outcome(ReputationOutcome::Completed, 2_000);
        rec.apply_outcome(ReputationOutcome::Completed, 3_000);
        let three = compute_effective_reputation(Some(&rec), &policy, 4_000);
        assert!(!three.is_cold_start);
        assert!((three.effective_rate - 1.0).abs() < 1e-9);
        assert_eq!(three.derived_tier, DerivedModelTier::Standard);

        rec.apply_outcome(ReputationOutcome::Completed, 4_000);
        rec.apply_outcome(ReputationOutcome::Completed, 5_000);
        let five = compute_effective_reputation(Some(&rec), &policy, 6_000);
        assert_eq!(five.derived_tier, DerivedModelTier::Frontier);
    }

    #[test]
    fn stale_decay_lowers_high_scores_and_never_rewards_poor_scores() {
        let policy = ReputationPolicy {
            decay_days: 10,
            cold_start_rate: 0.5,
            min_samples: 3,
        };
        let key = ModelReputationKey {
            provider: "google".into(),
            family: "gemini".into(),
            version: "4".into(),
            effort: ReasoningEffort::High,
        };

        let mut good = ModelReputationRecord::empty(key.clone());
        for i in 0..5 {
            good.apply_outcome(ReputationOutcome::Completed, 1_000 + i);
        }
        // Within 10-day window: unchanged.
        let fresh = compute_effective_reputation(Some(&good), &policy, 1_004 + 10 * MS_PER_DAY);
        assert!(!fresh.is_stale);
        assert!((fresh.effective_rate - 1.0).abs() < 1e-9);
        assert_eq!(fresh.derived_tier, DerivedModelTier::Frontier);

        // One full decay period past threshold (20 days total): halfway from 1.0 to 0.5 = 0.75, tier drops to Any.
        let stale = compute_effective_reputation(Some(&good), &policy, 1_004 + 20 * MS_PER_DAY);
        assert!(stale.is_stale);
        assert!((stale.effective_rate - 0.75).abs() < 1e-9);
        assert_eq!(stale.derived_tier, DerivedModelTier::Any);

        // Poor performer (0/5 = 0.0) idling past decay threshold stays 0.0 (never decays UP to 0.5).
        let mut poor = ModelReputationRecord::empty(key);
        for i in 0..5 {
            poor.apply_outcome(ReputationOutcome::Rejected, 1_000 + i);
        }
        let poor_stale =
            compute_effective_reputation(Some(&poor), &policy, 1_004 + 60 * MS_PER_DAY);
        assert!(poor_stale.is_stale);
        assert!((poor_stale.effective_rate - 0.0).abs() < 1e-9);
    }

    #[test]
    fn version_bump_isolates_reputation_lookup() {
        let v1 = entry("google", "gemini", "4.0", ReasoningEffort::High);
        let v2 = entry("google", "gemini", "4.1", ReasoningEffort::High);
        let mut rec = ModelReputationRecord::empty(ModelReputationKey::from_manifest_entry(&v1));
        for i in 0..5 {
            rec.apply_outcome(ReputationOutcome::Completed, 100 + i);
        }
        assert!(lookup_reputation(std::slice::from_ref(&rec), &v1).is_some());
        assert!(lookup_reputation(std::slice::from_ref(&rec), &v2).is_none());
    }
}
