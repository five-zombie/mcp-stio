//! Opt-in bounded capability probes and effort auto-calibration rules (F40 / RFC #4).
//!
//! Pure domain logic (no I/O, no regex) so probe key validation, reputation bypass
//! evaluation, and historical actual-vs-estimated duration calibration stay deterministic
//! and add zero overhead on normal MCP hot paths.

use serde::{Deserialize, Serialize};

use crate::capability::{EffortEstimate, WorkspaceCapabilityPolicy};
use crate::reputation::{
    ModelReputationRecord, RATE_EPSILON, ReputationPolicy, compute_effective_reputation,
};

/// Default TTL for a passing session capability probe result (7 days).
pub const DEFAULT_PROBE_TTL_MS: i64 = 7 * 86_400_000;
/// Maximum configurable TTL for a passing capability probe (90 days).
pub const MAX_PROBE_TTL_MS: i64 = 90 * 86_400_000;
/// Default wait timeout when executing a bounded capability probe (30 seconds).
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 30_000;
/// Default empirical acceptance rate allowing proven models to bypass `require_probe = true`.
pub const DEFAULT_PROBE_REPUTATION_BYPASS_RATE: f64 = 0.80;
/// Default minimum non-stale observation count required to bypass `require_probe = true`.
pub const DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES: u64 = 5;
/// Maximum length for `probe_key`.
pub const MAX_PROBE_KEY_LEN: usize = 64;
/// Maximum length for `description`.
pub const MAX_PROBE_DESCRIPTION_LEN: usize = 512;
/// Maximum UTF-8 characters retained in `session_probe_results.output_tail`.
pub const MAX_PROBE_OUTPUT_TAIL_CHARS: usize = 2_048;

/// Actual / expected ratio threshold above which an effort bucket is flagged `underestimated`.
pub const CALIBRATION_DRIFT_RATIO_HIGH: f64 = 1.5;
/// Actual / expected ratio threshold below which an effort bucket is flagged `overestimated`.
pub const CALIBRATION_DRIFT_RATIO_LOW: f64 = 0.5;
/// Minimum completed tickets with recorded duration before flagging drift on an effort bucket.
pub const DEFAULT_CALIBRATION_MIN_SAMPLES: usize = 2;
/// Maximum completed tickets loaded when summarizing effort calibration for planners.
pub const MAX_CALIBRATION_SAMPLES: usize = 500;

/// Server-evaluated status of a ticket's `require_probe` gate for one claiming session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeGateStatus {
    pub probe_id: Option<String>,
    pub probe_passed: bool,
    pub reputation_bypass_applied: bool,
    pub required_bypass_rate: f64,
    pub required_bypass_min_samples: u64,
}

impl ProbeGateStatus {
    pub fn satisfied(&self) -> bool {
        self.probe_passed || self.reputation_bypass_applied
    }

    pub fn failure_reason(&self) -> String {
        match self.probe_id.as_deref() {
            Some(pid) => format!(
                "pass capability probe '{pid}' via session.run_probe (or reach >= {:.0}% effective acceptance rate over >= {} non-stale ticket(s))",
                self.required_bypass_rate * 100.0,
                self.required_bypass_min_samples
            ),
            None => format!(
                "pass an enabled workspace capability probe via session.run_probe (or reach >= {:.0}% effective acceptance rate over >= {} non-stale ticket(s))",
                self.required_bypass_rate * 100.0,
                self.required_bypass_min_samples
            ),
        }
    }
}

/// Validates and lowercases a probe key without regex (ASCII alnum start, `[a-z0-9._-]`).
pub fn normalize_probe_key(raw: &str) -> Result<String, String> {
    let key = raw.trim().to_ascii_lowercase();
    if key.is_empty() || key.len() > MAX_PROBE_KEY_LEN {
        return Err(format!(
            "invalid probe_key: expected 1..={MAX_PROBE_KEY_LEN} characters"
        ));
    }
    let bytes = key.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid probe_key '{raw}': must start with ASCII alphanumeric character"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid probe_key '{raw}': only ASCII alphanumeric and _ - . are allowed"
        ));
    }
    Ok(key)
}

/// Truncates command output tail to at most `max_chars` UTF-8 scalar values.
pub fn truncate_output_tail(raw: &str, max_chars: usize) -> String {
    let count = raw.chars().count();
    if count <= max_chars {
        return raw.to_string();
    }
    let skip = count.saturating_sub(max_chars);
    raw.chars().skip(skip).collect()
}

/// Returns `true` when a model's non-stale empirical reputation meets the probe bypass threshold.
pub fn is_reputation_bypass_eligible(
    rep: Option<&ModelReputationRecord>,
    rep_policy: &ReputationPolicy,
    bypass_rate: f64,
    bypass_min_samples: u64,
    now_ms: i64,
) -> bool {
    if !bypass_rate.is_finite() || !(0.0..=1.0).contains(&bypass_rate) {
        return false;
    }
    let eff = compute_effective_reputation(rep, rep_policy, now_ms);
    !eff.is_stale
        && eff.total_observations >= bypass_min_samples
        && eff.effective_rate + RATE_EPSILON >= bypass_rate
}

/// Expected claim duration baseline (ms) corresponding to each `EffortEstimate` tier.
pub fn expected_window_ms_for_effort(
    effort: EffortEstimate,
    policy: &WorkspaceCapabilityPolicy,
) -> i64 {
    match effort {
        EffortEstimate::Xs => policy.xs_claim_window_ms.max(1),
        EffortEstimate::S => policy.s_claim_window_ms.max(1),
        EffortEstimate::M => policy.m_claim_window_ms.max(1),
        EffortEstimate::L => policy
            .m_claim_window_ms
            .max(1)
            .saturating_mul(policy.m_max_claim_extends.max(1)),
    }
}

/// Suggests the lightest `EffortEstimate` whose expected window accommodates `duration_ms`.
pub fn suggested_effort_for_duration(
    duration_ms: i64,
    policy: &WorkspaceCapabilityPolicy,
) -> EffortEstimate {
    for effort in [
        EffortEstimate::Xs,
        EffortEstimate::S,
        EffortEstimate::M,
        EffortEstimate::L,
    ] {
        if duration_ms <= expected_window_ms_for_effort(effort, policy) {
            return effort;
        }
    }
    EffortEstimate::L
}

/// One completed ticket observation for effort calibration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortCalibrationSample {
    pub effort: EffortEstimate,
    pub actual_duration_ms: i64,
}

/// Aggregated calibration statistics for a single `EffortEstimate` tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffortCalibrationBucket {
    pub effort: EffortEstimate,
    pub sample_count: usize,
    pub expected_window_ms: i64,
    pub avg_duration_ms: i64,
    pub median_duration_ms: i64,
    pub min_duration_ms: i64,
    pub max_duration_ms: i64,
    pub deviation_ratio: f64,
    pub suggested_effort: EffortEstimate,
    pub drift_status: String,
}

/// Planner-facing summary comparing historical actual durations against estimated effort windows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffortCalibrationSummary {
    pub total_samples: usize,
    pub min_samples_for_drift: usize,
    pub has_drift: bool,
    pub buckets: Vec<EffortCalibrationBucket>,
}

/// Computes deterministic per-effort deviation summaries without mutating planner estimates.
pub fn compute_effort_calibration(
    samples: &[EffortCalibrationSample],
    policy: &WorkspaceCapabilityPolicy,
) -> EffortCalibrationSummary {
    let mut has_drift = false;
    let mut buckets = Vec::new();
    let mut total_samples = 0usize;

    for effort in [
        EffortEstimate::Xs,
        EffortEstimate::S,
        EffortEstimate::M,
        EffortEstimate::L,
    ] {
        let mut durations: Vec<i64> = samples
            .iter()
            .filter(|s| s.effort == effort && s.actual_duration_ms >= 0)
            .map(|s| s.actual_duration_ms)
            .collect();
        if durations.is_empty() {
            continue;
        }
        durations.sort_unstable();
        let count = durations.len();
        total_samples += count;
        let sum: i128 = durations.iter().map(|d| i128::from(*d)).sum();
        let avg = (sum / (count as i128)) as i64;
        let median = if count % 2 == 1 {
            durations[count / 2]
        } else {
            let mid = count / 2;
            ((i128::from(durations[mid - 1]) + i128::from(durations[mid])) / 2) as i64
        };
        let min_d = durations[0];
        let max_d = durations[count - 1];
        let expected_ms = expected_window_ms_for_effort(effort, policy);
        let ratio = (avg as f64) / (expected_ms as f64);
        let suggested = suggested_effort_for_duration(avg, policy);
        let drift_status = if count < DEFAULT_CALIBRATION_MIN_SAMPLES {
            "insufficient_data"
        } else if ratio > CALIBRATION_DRIFT_RATIO_HIGH && suggested != effort {
            has_drift = true;
            "underestimated"
        } else if ratio < CALIBRATION_DRIFT_RATIO_LOW && suggested != effort {
            has_drift = true;
            "overestimated"
        } else {
            "aligned"
        };

        buckets.push(EffortCalibrationBucket {
            effort,
            sample_count: count,
            expected_window_ms: expected_ms,
            avg_duration_ms: avg,
            median_duration_ms: median,
            min_duration_ms: min_d,
            max_duration_ms: max_d,
            deviation_ratio: (ratio * 100.0).round() / 100.0,
            suggested_effort: suggested,
            drift_status: drift_status.to_string(),
        });
    }

    EffortCalibrationSummary {
        total_samples,
        min_samples_for_drift: DEFAULT_CALIBRATION_MIN_SAMPLES,
        has_drift,
        buckets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::ReasoningEffort;
    use crate::reputation::{MS_PER_DAY, ModelReputationKey, ReputationOutcome};

    #[test]
    fn normalizes_probe_key_and_truncates_output_tail() {
        assert_eq!(
            normalize_probe_key("  Rust_Ownership-v1.0 ").unwrap(),
            "rust_ownership-v1.0"
        );
        assert!(normalize_probe_key("").is_err());
        assert!(normalize_probe_key("-bad").is_err());
        assert!(normalize_probe_key("a/b").is_err());
        assert!(normalize_probe_key(&"x".repeat(MAX_PROBE_KEY_LEN + 1)).is_err());

        assert_eq!(truncate_output_tail("abcdef", 4), "cdef");
        assert_eq!(truncate_output_tail("abc", 10), "abc");
        assert_eq!(truncate_output_tail("héllo-wörld", 5), "wörld");
    }

    #[test]
    fn reputation_bypass_rejects_cold_start_low_rate_and_stale_models() {
        let policy = ReputationPolicy::default();
        assert!(!is_reputation_bypass_eligible(None, &policy, 0.8, 5, 1_000));

        let key = ModelReputationKey {
            provider: "google".into(),
            family: "gemini".into(),
            version: "4".into(),
            effort: ReasoningEffort::High,
        };
        let mut rec = ModelReputationRecord::empty(key);
        for i in 0..4 {
            rec.apply_outcome(ReputationOutcome::Completed, 1_000 + i);
        }
        // Only 4 observations (< 5 required)
        assert!(!is_reputation_bypass_eligible(
            Some(&rec),
            &policy,
            0.8,
            5,
            2_000
        ));

        // 5 completed (100% >= 80%, fresh) -> eligible
        rec.apply_outcome(ReputationOutcome::Completed, 1_010);
        assert!(is_reputation_bypass_eligible(
            Some(&rec),
            &policy,
            0.8,
            5,
            2_000
        ));

        // Stale (> 30d without activity) -> ineligible
        assert!(!is_reputation_bypass_eligible(
            Some(&rec),
            &policy,
            0.8,
            5,
            1_010 + 31 * MS_PER_DAY
        ));
    }

    #[test]
    fn calibration_detects_underestimated_overestimated_and_aligned_buckets() {
        let policy = WorkspaceCapabilityPolicy::default();
        let samples = vec![
            // XS expected = 180_000 (3m); actual avg = 1_200_000 (20m) -> underestimated, suggest S
            EffortCalibrationSample {
                effort: EffortEstimate::Xs,
                actual_duration_ms: 900_000,
            },
            EffortCalibrationSample {
                effort: EffortEstimate::Xs,
                actual_duration_ms: 1_500_000,
            },
            // S expected = 1_800_000 (30m); actual avg = 1_500_000 (25m) -> aligned
            EffortCalibrationSample {
                effort: EffortEstimate::S,
                actual_duration_ms: 1_400_000,
            },
            EffortCalibrationSample {
                effort: EffortEstimate::S,
                actual_duration_ms: 1_600_000,
            },
            // M expected = 1_800_000 (30m); single sample -> insufficient_data
            EffortCalibrationSample {
                effort: EffortEstimate::M,
                actual_duration_ms: 60_000,
            },
        ];

        let summary = compute_effort_calibration(&samples, &policy);
        assert_eq!(summary.total_samples, 5);
        assert!(summary.has_drift);

        let xs = summary
            .buckets
            .iter()
            .find(|b| b.effort == EffortEstimate::Xs)
            .unwrap();
        assert_eq!(xs.drift_status, "underestimated");
        assert_eq!(xs.suggested_effort, EffortEstimate::S);
        assert_eq!(xs.avg_duration_ms, 1_200_000);
        assert_eq!(xs.median_duration_ms, 1_200_000);

        let s_bucket = summary
            .buckets
            .iter()
            .find(|b| b.effort == EffortEstimate::S)
            .unwrap();
        assert_eq!(s_bucket.drift_status, "aligned");

        let m_bucket = summary
            .buckets
            .iter()
            .find(|b| b.effort == EffortEstimate::M)
            .unwrap();
        assert_eq!(m_bucket.drift_status, "insufficient_data");
    }
}
