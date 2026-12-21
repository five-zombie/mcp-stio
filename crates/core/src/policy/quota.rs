//! Per-workspace token, call, and cost quota tracking.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Per-workspace resource and rate-budget limits (`0` = unlimited).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceQuotaConfig {
    #[serde(default)]
    pub max_tool_calls_per_minute: u64,
    #[serde(default)]
    pub max_execution_ms_per_hour: u64,
    #[serde(default)]
    pub max_buffer_bytes: u64,
    #[serde(default)]
    pub max_index_symbols: u64,
    #[serde(default)]
    pub max_daily_tokens: u64,
    /// Optional estimated input price in micro-USD per 1,000 tokens (e.g. $3/1M = 3000 micros/1K).
    #[serde(default)]
    pub cost_per_1k_input_micros: u64,
    /// Optional estimated output price in micro-USD per 1,000 tokens.
    #[serde(default)]
    pub cost_per_1k_output_micros: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaUsageSnapshot {
    pub daily_tokens: u64,
    pub buffer_bytes: u64,
    pub index_symbols: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaViolation {
    pub resource: String,
    pub limit: u64,
    pub current: u64,
    pub retry_after_secs: u64,
    pub message: String,
}

#[derive(Debug, Default)]
struct WorkspaceQuotaWindow {
    call_timestamps_ms: VecDeque<i64>,
    exec_samples: VecDeque<(i64, u64)>,
}

/// Deterministic sliding-window quota tracker isolated per workspace.
#[derive(Debug, Default)]
pub struct QuotaTracker {
    windows: HashMap<String, WorkspaceQuotaWindow>,
}

pub(super) const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_SECS: i64 = 86_400;

impl QuotaTracker {
    /// Evaluate all workspace quota limits deterministically at `now_ms`.
    /// Records the call timestamp only if all checks pass.
    pub fn check_and_record_call(
        &mut self,
        workspace_id: &str,
        cfg: &WorkspaceQuotaConfig,
        snapshot: QuotaUsageSnapshot,
        now_ms: i64,
    ) -> Result<(), QuotaViolation> {
        let win = self.windows.entry(workspace_id.to_string()).or_default();

        // 1. Sliding 60-second tool-call rate limit
        let min_call_ts = now_ms.saturating_sub(MINUTE_MS);
        while let Some(&front) = win.call_timestamps_ms.front() {
            if front <= min_call_ts {
                win.call_timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        if cfg.max_tool_calls_per_minute > 0
            && (win.call_timestamps_ms.len() as u64) >= cfg.max_tool_calls_per_minute
        {
            let oldest = win.call_timestamps_ms.front().copied().unwrap_or(now_ms);
            let retry_ms = oldest
                .saturating_add(MINUTE_MS)
                .saturating_sub(now_ms)
                .max(1_000);
            let retry_after_secs = (retry_ms as u64).div_ceil(1_000);
            return Err(QuotaViolation {
                resource: "tool_calls_per_minute".to_string(),
                limit: cfg.max_tool_calls_per_minute,
                current: win.call_timestamps_ms.len() as u64,
                retry_after_secs,
                message: format!(
                    "workspace tool_calls_per_minute quota exceeded ({}/{})",
                    win.call_timestamps_ms.len(),
                    cfg.max_tool_calls_per_minute
                ),
            });
        }

        // 2. Sliding 1-hour execution duration budget
        let min_exec_ts = now_ms.saturating_sub(HOUR_MS);
        while let Some(&(ts, _)) = win.exec_samples.front() {
            if ts <= min_exec_ts {
                win.exec_samples.pop_front();
            } else {
                break;
            }
        }
        if cfg.max_execution_ms_per_hour > 0 {
            let total_exec_ms: u64 = win
                .exec_samples
                .iter()
                .fold(0u64, |acc, &(_, dur)| acc.saturating_add(dur));
            if total_exec_ms >= cfg.max_execution_ms_per_hour {
                let oldest = win
                    .exec_samples
                    .front()
                    .map(|&(ts, _)| ts)
                    .unwrap_or(now_ms);
                let retry_ms = oldest
                    .saturating_add(HOUR_MS)
                    .saturating_sub(now_ms)
                    .max(1_000);
                let retry_after_secs = (retry_ms as u64).div_ceil(1_000);
                return Err(QuotaViolation {
                    resource: "execution_ms_per_hour".to_string(),
                    limit: cfg.max_execution_ms_per_hour,
                    current: total_exec_ms,
                    retry_after_secs,
                    message: format!(
                        "workspace execution_ms_per_hour quota exceeded ({total_exec_ms}/{})",
                        cfg.max_execution_ms_per_hour
                    ),
                });
            }
        }

        // 3. Daily UTC token budget
        if cfg.max_daily_tokens > 0 && snapshot.daily_tokens >= cfg.max_daily_tokens {
            let secs_in_day = now_ms.div_euclid(1_000).rem_euclid(DAY_SECS);
            let retry_after_secs = (DAY_SECS - secs_in_day).max(1) as u64;
            return Err(QuotaViolation {
                resource: "daily_tokens".to_string(),
                limit: cfg.max_daily_tokens,
                current: snapshot.daily_tokens,
                retry_after_secs,
                message: format!(
                    "workspace daily_tokens quota exceeded ({}/{})",
                    snapshot.daily_tokens, cfg.max_daily_tokens
                ),
            });
        }

        // 4. Virtual buffer RAM limit
        if cfg.max_buffer_bytes > 0 && snapshot.buffer_bytes >= cfg.max_buffer_bytes {
            return Err(QuotaViolation {
                resource: "buffer_bytes".to_string(),
                limit: cfg.max_buffer_bytes,
                current: snapshot.buffer_bytes,
                retry_after_secs: 60,
                message: format!(
                    "workspace buffer_bytes quota exceeded ({}/{})",
                    snapshot.buffer_bytes, cfg.max_buffer_bytes
                ),
            });
        }

        // 5. Cross-file symbol index limit
        if cfg.max_index_symbols > 0 && snapshot.index_symbols > cfg.max_index_symbols {
            return Err(QuotaViolation {
                resource: "index_symbols".to_string(),
                limit: cfg.max_index_symbols,
                current: snapshot.index_symbols,
                retry_after_secs: 60,
                message: format!(
                    "workspace index_symbols quota exceeded ({}/{})",
                    snapshot.index_symbols, cfg.max_index_symbols
                ),
            });
        }

        win.call_timestamps_ms.push_back(now_ms);
        Ok(())
    }

    /// Record completed tool execution duration into the workspace's 1-hour sliding window.
    pub fn record_execution_ms(&mut self, workspace_id: &str, duration_ms: u64, now_ms: i64) {
        if duration_ms == 0 {
            return;
        }
        let win = self.windows.entry(workspace_id.to_string()).or_default();
        let min_exec_ts = now_ms.saturating_sub(HOUR_MS);
        while let Some(&(ts, _)) = win.exec_samples.front() {
            if ts <= min_exec_ts {
                win.exec_samples.pop_front();
            } else {
                break;
            }
        }
        win.exec_samples.push_back((now_ms, duration_ms));
    }
}

/// Format `now_ms` (Unix epoch milliseconds) as UTC `YYYY-MM-DD` without external date crates.
pub fn utc_bucket_day(now_ms: i64) -> String {
    let days = now_ms.div_euclid(1_000).div_euclid(DAY_SECS);
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Deterministic byte-to-token heuristic (~4 bytes/token, rounded up for non-empty payloads).
pub fn estimate_tokens(bytes: usize) -> u64 {
    if bytes == 0 {
        0
    } else {
        (bytes as u64).div_ceil(4)
    }
}

/// Estimate cost in micro-USD (`1_000_000` = $1.00) from configured per-1K-token rates.
pub fn estimate_cost_micros(
    input_tokens: u64,
    output_tokens: u64,
    cfg: &WorkspaceQuotaConfig,
) -> u64 {
    let in_cost = input_tokens
        .saturating_mul(cfg.cost_per_1k_input_micros)
        .div_ceil(1_000);
    let out_cost = output_tokens
        .saturating_mul(cfg.cost_per_1k_output_micros)
        .div_ceil(1_000);
    in_cost.saturating_add(out_cost)
}
