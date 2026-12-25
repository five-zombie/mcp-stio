//! Per-session call fingerprinting and circuit breaker guard.

use super::quota::MINUTE_MS;
use crate::commit_parity::DEFAULT_MAX_PARITY_EXEMPT_RETRIES;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

pub const DEFAULT_MAX_IDENTICAL_CALLS: usize = 4;
pub const DEFAULT_MAX_CONSECUTIVE_ERRORS: usize = 5;
pub const DEFAULT_SESSION_MAX_CALLS_PER_MINUTE: usize = 120;
pub const DEFAULT_SESSION_GUARD_WINDOW_MS: i64 = 60_000;
pub const DEFAULT_SESSION_GUARD_COOLDOWN_MS: i64 = 30_000;
pub const DEFAULT_MAX_TRACKED_SESSIONS: usize = 1_024;
const DEFAULT_RECENT_RING_CAPACITY: usize = 64;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[inline]
fn fnv1a_str(s: &str) -> u64 {
    fnv1a_update(FNV1A_OFFSET_BASIS, s.as_bytes())
}

fn is_session_meta_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("session_id")
        || key.eq_ignore_ascii_case("session-id")
        || key.eq_ignore_ascii_case("mcp_session_id")
        || key.eq_ignore_ascii_case("mcp-session-id")
        || key == "_meta"
}

fn hash_json_canonical(mut hash: u64, value: &serde_json::Value) -> u64 {
    match value {
        serde_json::Value::Null => fnv1a_update(hash, &[0x00]),
        serde_json::Value::Bool(b) => fnv1a_update(hash, &[0x01, u8::from(*b)]),
        serde_json::Value::Number(n) => {
            hash = fnv1a_update(hash, &[0x02]);
            let s = n.to_string();
            hash = fnv1a_update(hash, &(s.len() as u64).to_le_bytes());
            fnv1a_update(hash, s.as_bytes())
        }
        serde_json::Value::String(s) => {
            hash = fnv1a_update(hash, &[0x03]);
            hash = fnv1a_update(hash, &(s.len() as u64).to_le_bytes());
            fnv1a_update(hash, s.as_bytes())
        }
        serde_json::Value::Array(arr) => {
            hash = fnv1a_update(hash, &[0x04]);
            hash = fnv1a_update(hash, &(arr.len() as u64).to_le_bytes());
            for item in arr {
                hash = hash_json_canonical(hash, item);
            }
            hash
        }
        serde_json::Value::Object(map) => {
            hash = fnv1a_update(hash, &[0x05]);
            let mut keys: Vec<&String> = map
                .keys()
                .filter(|k| !is_session_meta_key(k.as_str()))
                .collect();
            keys.sort_unstable();
            hash = fnv1a_update(hash, &(keys.len() as u64).to_le_bytes());
            for k in keys {
                hash = fnv1a_update(hash, &(k.len() as u64).to_le_bytes());
                hash = fnv1a_update(hash, k.as_bytes());
                if let Some(v) = map.get(k) {
                    hash = hash_json_canonical(hash, v);
                }
            }
            hash
        }
    }
}

/// Deterministic 64-bit FNV-1a fingerprint for tool arguments.
///
/// Ignores session metadata keys (`session_id`, `session-id`, `mcp_session_id`,
/// `mcp-session-id`, `_meta`) and sorts object keys so equivalent payloads
/// hash identically while distinct arguments (e.g. different file paths) hash
/// differently.
pub fn fingerprint_tool_args(args: &serde_json::Value) -> u64 {
    hash_json_canonical(FNV1A_OFFSET_BASIS, args)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGuardConfig {
    #[serde(default = "default_session_guard_enabled")]
    pub enabled: bool,
    /// Maximum identical `(tool_name, args_hash)` calls allowed within `window_ms` (`0` = disabled).
    #[serde(default = "default_max_identical_calls")]
    pub max_identical_calls: usize,
    /// Maximum consecutive error outcomes within `window_ms` before tripping (`0` = disabled).
    #[serde(default = "default_max_consecutive_errors")]
    pub max_consecutive_errors: usize,
    /// Maximum total tool calls per 60-second sliding window per session (`0` = disabled).
    #[serde(default = "default_session_max_calls_per_minute")]
    pub max_calls_per_minute: usize,
    /// Sliding window duration in milliseconds for loop & consecutive-error detection.
    #[serde(default = "default_session_guard_window_ms")]
    pub window_ms: i64,
    /// Cooldown duration in milliseconds while the circuit breaker stays tripped.
    #[serde(default = "default_session_guard_cooldown_ms")]
    pub cooldown_ms: i64,
    /// Maximum number of `(workspace_id, session_id)` entries retained in memory.
    #[serde(default = "default_max_tracked_sessions")]
    pub max_tracked_sessions: usize,
}

fn default_session_guard_enabled() -> bool {
    true
}
fn default_max_identical_calls() -> usize {
    DEFAULT_MAX_IDENTICAL_CALLS
}
fn default_max_consecutive_errors() -> usize {
    DEFAULT_MAX_CONSECUTIVE_ERRORS
}
fn default_session_max_calls_per_minute() -> usize {
    DEFAULT_SESSION_MAX_CALLS_PER_MINUTE
}
fn default_session_guard_window_ms() -> i64 {
    DEFAULT_SESSION_GUARD_WINDOW_MS
}
fn default_session_guard_cooldown_ms() -> i64 {
    DEFAULT_SESSION_GUARD_COOLDOWN_MS
}
fn default_max_tracked_sessions() -> usize {
    DEFAULT_MAX_TRACKED_SESSIONS
}

impl Default for SessionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_identical_calls: DEFAULT_MAX_IDENTICAL_CALLS,
            max_consecutive_errors: DEFAULT_MAX_CONSECUTIVE_ERRORS,
            max_calls_per_minute: DEFAULT_SESSION_MAX_CALLS_PER_MINUTE,
            window_ms: DEFAULT_SESSION_GUARD_WINDOW_MS,
            cooldown_ms: DEFAULT_SESSION_GUARD_COOLDOWN_MS,
            max_tracked_sessions: DEFAULT_MAX_TRACKED_SESSIONS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionGuardReason {
    IdenticalLoop,
    ConsecutiveErrors,
    SessionQuotaExceeded,
}

impl SessionGuardReason {
    pub fn error_code(self) -> &'static str {
        match self {
            SessionGuardReason::IdenticalLoop | SessionGuardReason::ConsecutiveErrors => {
                "agent_loop_detected"
            }
            SessionGuardReason::SessionQuotaExceeded => "session_tool_quota_exceeded",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SessionGuardReason::IdenticalLoop => "identical_loop",
            SessionGuardReason::ConsecutiveErrors => "consecutive_errors",
            SessionGuardReason::SessionQuotaExceeded => "session_quota_exceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGuardViolation {
    pub code: String,
    pub reason: SessionGuardReason,
    pub tool: String,
    pub replan_hint: String,
    pub cooldown_remaining_ms: u64,
    pub retry_after_ms: u64,
    pub newly_tripped: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBreakerStatus {
    pub status: String,
    pub tripped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trip_reason: Option<SessionGuardReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_tool: Option<String>,
    pub cooldown_remaining_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replan_hint: Option<String>,
    pub calls_in_last_minute: usize,
    pub consecutive_errors: usize,
    pub trip_count: u64,
}

impl SessionBreakerStatus {
    pub fn healthy() -> Self {
        Self {
            status: "healthy".to_string(),
            tripped: false,
            trip_reason: None,
            tripped_tool: None,
            cooldown_remaining_ms: 0,
            replan_hint: None,
            calls_in_last_minute: 0,
            consecutive_errors: 0,
            trip_count: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RecentCallEntry {
    ts_ms: i64,
    sig: (u64, u64),
}

#[derive(Debug, Clone)]
struct TrippedState {
    reason: SessionGuardReason,
    tool: String,
    tripped_until_ms: i64,
    replan_hint: String,
}

#[derive(Debug, Default)]
struct SessionGuardState {
    last_seen_ms: i64,
    call_timestamps_ms: VecDeque<i64>,
    recent_calls: VecDeque<RecentCallEntry>,
    recent_sig_counts: HashMap<(u64, u64), usize>,
    consecutive_errors: usize,
    last_error_ts_ms: Option<i64>,
    tripped: Option<TrippedState>,
    trip_count: u64,
}

impl SessionGuardState {
    fn pop_oldest_recent(&mut self) {
        if let Some(old) = self.recent_calls.pop_front()
            && let Some(cnt) = self.recent_sig_counts.get_mut(&old.sig)
        {
            if *cnt <= 1 {
                self.recent_sig_counts.remove(&old.sig);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune(&mut self, now_ms: i64, window_ms: i64) {
        let min_call_ts = now_ms.saturating_sub(MINUTE_MS);
        while let Some(&front) = self.call_timestamps_ms.front() {
            if front <= min_call_ts {
                self.call_timestamps_ms.pop_front();
            } else {
                break;
            }
        }

        let effective_win = window_ms.max(1);
        let min_recent_ts = now_ms.saturating_sub(effective_win);
        while let Some(front) = self.recent_calls.front() {
            if front.ts_ms <= min_recent_ts {
                self.pop_oldest_recent();
            } else {
                break;
            }
        }

        if let Some(last_err) = self.last_error_ts_ms
            && last_err <= min_recent_ts
        {
            self.consecutive_errors = 0;
            self.last_error_ts_ms = None;
        }

        // Auto-recover once cooldown expires and clear loop history so the
        // session resumes with a clean slate.
        if let Some(ref tripped) = self.tripped
            && now_ms >= tripped.tripped_until_ms
        {
            self.tripped = None;
            self.consecutive_errors = 0;
            self.last_error_ts_ms = None;
            self.recent_calls.clear();
            self.recent_sig_counts.clear();
        }
    }

    fn pop_newest_matching_recent(&mut self, sig: (u64, u64)) {
        if let Some(back) = self.recent_calls.back()
            && back.sig == sig
        {
            self.recent_calls.pop_back();
            if let Some(cnt) = self.recent_sig_counts.get_mut(&sig) {
                if *cnt <= 1 {
                    self.recent_sig_counts.remove(&sig);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn push_recent(&mut self, ts_ms: i64, sig: (u64, u64)) {
        while self.recent_calls.len() >= DEFAULT_RECENT_RING_CAPACITY {
            self.pop_oldest_recent();
        }
        self.recent_calls.push_back(RecentCallEntry { ts_ms, sig });
        *self.recent_sig_counts.entry(sig).or_insert(0) += 1;
    }

    fn reset_breaker(&mut self) {
        self.tripped = None;
        self.consecutive_errors = 0;
        self.last_error_ts_ms = None;
        self.recent_calls.clear();
        self.recent_sig_counts.clear();
        self.call_timestamps_ms.clear();
    }

    fn to_status(&self, now_ms: i64) -> SessionBreakerStatus {
        if let Some(ref t) = self.tripped {
            let remaining = t.tripped_until_ms.saturating_sub(now_ms).max(0) as u64;
            SessionBreakerStatus {
                status: "tripped".to_string(),
                tripped: true,
                trip_reason: Some(t.reason),
                tripped_tool: Some(t.tool.clone()),
                cooldown_remaining_ms: remaining,
                replan_hint: Some(t.replan_hint.clone()),
                calls_in_last_minute: self.call_timestamps_ms.len(),
                consecutive_errors: self.consecutive_errors,
                trip_count: self.trip_count,
            }
        } else {
            SessionBreakerStatus {
                status: "healthy".to_string(),
                tripped: false,
                trip_reason: None,
                tripped_tool: None,
                cooldown_remaining_ms: 0,
                replan_hint: None,
                calls_in_last_minute: self.call_timestamps_ms.len(),
                consecutive_errors: self.consecutive_errors,
                trip_count: self.trip_count,
            }
        }
    }
}

/// Returns `true` when a guided gate rejection (`commit_parity_rejected`,
/// `partial_split_commit`, `srp_gate_rejected`, or `pending_human_review`)
/// should not increment the consecutive-error circuit breaker (`T-43.5`, `T-44.3`).
pub fn is_guided_rejection_exempt(
    error_code: &str,
    ticket_reject_count: Option<u64>,
    max_exempt_retries: u64,
) -> bool {
    match error_code {
        "pending_human_review" => true,
        "commit_parity_rejected" | "partial_split_commit" | "srp_gate_rejected" => {
            ticket_reject_count.unwrap_or(1) <= max_exempt_retries
        }
        _ => false,
    }
}

/// Bounded, O(1) in-memory runaway loop circuit breaker & per-session quota tracker,
/// isolated by `(workspace_id, session_id)`.
#[derive(Debug, Default)]
pub struct SessionGuardTracker {
    config: SessionGuardConfig,
    sessions: HashMap<(String, String), SessionGuardState>,
}

impl SessionGuardTracker {
    pub fn new(config: SessionGuardConfig) -> Self {
        Self {
            config,
            sessions: HashMap::new(),
        }
    }

    pub fn config(&self) -> &SessionGuardConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: SessionGuardConfig) {
        self.config = config;
    }

    fn evict_if_needed(&mut self, now_ms: i64) {
        let cap = self.config.max_tracked_sessions.max(1);
        if self.sessions.len() < cap {
            return;
        }
        let stale_ttl = self
            .config
            .window_ms
            .max(self.config.cooldown_ms)
            .max(MINUTE_MS)
            .saturating_mul(2);
        let stale_cutoff = now_ms.saturating_sub(stale_ttl);
        self.sessions.retain(|_, st| {
            let active_trip = st
                .tripped
                .as_ref()
                .is_some_and(|t| now_ms < t.tripped_until_ms);
            active_trip || st.last_seen_ms > stale_cutoff
        });

        while self.sessions.len() >= cap {
            let lru_key = self
                .sessions
                .iter()
                .min_by_key(|(_, st)| st.last_seen_ms)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru_key {
                self.sessions.remove(&k);
            } else {
                break;
            }
        }
    }

    fn get_or_insert_state(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        now_ms: i64,
    ) -> &mut SessionGuardState {
        let key = (workspace_id.to_string(), session_id.to_string());
        if !self.sessions.contains_key(&key) {
            self.evict_if_needed(now_ms);
            self.sessions
                .insert(key.clone(), SessionGuardState::default());
        }
        let st = self.sessions.entry(key).or_default();
        st.last_seen_ms = now_ms;
        st
    }

    /// Evaluate admission for `(workspace_id, session_id)` before tool execution.
    ///
    /// Order of checks:
    /// 1. Active circuit breaker cooldown -> `agent_loop_detected` (`newly_tripped = false`).
    /// 2. Per-session calls-per-minute quota -> `session_tool_quota_exceeded`.
    /// 3. Identical-call loop threshold -> trips breaker and returns `agent_loop_detected` (`newly_tripped = true`).
    ///
    /// On success, records the call timestamp and fingerprint in O(1).
    pub fn check_admission(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        now_ms: i64,
    ) -> Result<(), SessionGuardViolation> {
        if !self.config.enabled || session_id.trim().is_empty() {
            return Ok(());
        }
        let window_ms = self.config.window_ms;
        let cooldown_ms = self.config.cooldown_ms.max(1_000);
        let max_calls_per_minute = self.config.max_calls_per_minute;
        let max_identical_calls = self.config.max_identical_calls;

        let st = self.get_or_insert_state(workspace_id, session_id, now_ms);
        st.prune(now_ms, window_ms);

        // 1. Existing tripped breaker
        if let Some(ref t) = st.tripped {
            let remaining = t.tripped_until_ms.saturating_sub(now_ms).max(1) as u64;
            return Err(SessionGuardViolation {
                code: t.reason.error_code().to_string(),
                reason: t.reason,
                tool: t.tool.clone(),
                replan_hint: t.replan_hint.clone(),
                cooldown_remaining_ms: remaining,
                retry_after_ms: remaining,
                newly_tripped: false,
                message: format!(
                    "circuit breaker is open for session '{session_id}' ({}, retry in {}ms)",
                    t.reason.as_str(),
                    remaining
                ),
            });
        }

        // 2. Per-session tool calls per minute quota
        if max_calls_per_minute > 0 && st.call_timestamps_ms.len() >= max_calls_per_minute {
            let oldest = st.call_timestamps_ms.front().copied().unwrap_or(now_ms);
            let retry_after_ms = oldest
                .saturating_add(MINUTE_MS)
                .saturating_sub(now_ms)
                .max(1_000) as u64;
            let retry_secs = retry_after_ms.div_ceil(1_000);
            let current = st.call_timestamps_ms.len();
            return Err(SessionGuardViolation {
                code: SessionGuardReason::SessionQuotaExceeded
                    .error_code()
                    .to_string(),
                reason: SessionGuardReason::SessionQuotaExceeded,
                tool: tool_name.to_string(),
                replan_hint: format!(
                    "Per-session rate limit reached ({current}/{max_calls_per_minute} calls/min). Batch operations (e.g. batch.exec) or wait {retry_secs}s before issuing more tool calls."
                ),
                cooldown_remaining_ms: 0,
                retry_after_ms,
                newly_tripped: false,
                message: format!(
                    "session tool_calls_per_minute quota exceeded ({current}/{max_calls_per_minute})"
                ),
            });
        }

        // 3. Repeated identical call detection
        let sig = (fnv1a_str(tool_name), args_hash);
        if max_identical_calls > 0 {
            let identical_count = st.recent_sig_counts.get(&sig).copied().unwrap_or(0);
            if identical_count >= max_identical_calls {
                let replan_hint = format!(
                    "Stop repeating identical calls to '{tool_name}'. Inspect the previous tool output, change your arguments or strategy, or escalate to the user before retrying."
                );
                let tripped_until_ms = now_ms.saturating_add(cooldown_ms);
                st.tripped = Some(TrippedState {
                    reason: SessionGuardReason::IdenticalLoop,
                    tool: tool_name.to_string(),
                    tripped_until_ms,
                    replan_hint: replan_hint.clone(),
                });
                st.trip_count = st.trip_count.saturating_add(1);
                let cooldown_u64 = cooldown_ms as u64;
                return Err(SessionGuardViolation {
                    code: SessionGuardReason::IdenticalLoop.error_code().to_string(),
                    reason: SessionGuardReason::IdenticalLoop,
                    tool: tool_name.to_string(),
                    replan_hint,
                    cooldown_remaining_ms: cooldown_u64,
                    retry_after_ms: cooldown_u64,
                    newly_tripped: true,
                    message: format!(
                        "runaway loop detected: '{tool_name}' called identically {identical_count} times within {}ms",
                        window_ms
                    ),
                });
            }
        }

        // Admitted -> record call in sliding windows
        st.call_timestamps_ms.push_back(now_ms);
        st.push_recent(now_ms, sig);
        Ok(())
    }

    /// Record tool execution outcome with an optional structured error code and
    /// per-ticket guided retry count (`T-44.3`).
    ///
    /// Guided commit-parity / SRP rejections within the configured exempt retry limit
    /// (`<= 3` per ticket) and `pending_human_review` responses do not trip
    /// `agent_loop_detected`. Exceeding the retry limit counts as a normal error.
    #[allow(clippy::too_many_arguments)]
    pub fn record_outcome_with_code(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        error_code: Option<&str>,
        ticket_reject_count: Option<u64>,
        now_ms: i64,
    ) -> Option<SessionGuardViolation> {
        let Some(code) = error_code else {
            return self.record_outcome(
                workspace_id,
                session_id,
                tool_name,
                args_hash,
                false,
                now_ms,
            );
        };
        if is_guided_rejection_exempt(code, ticket_reject_count, DEFAULT_MAX_PARITY_EXEMPT_RETRIES)
        {
            if !self.config.enabled || session_id.trim().is_empty() {
                return None;
            }
            let window_ms = self.config.window_ms;
            let st = self.get_or_insert_state(workspace_id, session_id, now_ms);
            st.prune(now_ms, window_ms);
            if code == "pending_human_review" {
                let sig = (fnv1a_str(tool_name), args_hash);
                st.pop_newest_matching_recent(sig);
            }
            return None;
        }
        self.record_outcome(workspace_id, session_id, tool_name, args_hash, true, now_ms)
    }

    /// Record tool execution outcome (`is_error`).
    ///
    /// Resets the consecutive error counter on success. On consecutive errors
    /// reaching `max_consecutive_errors`, transitions the session breaker to
    /// tripped and returns `Some(SessionGuardViolation)` with `newly_tripped = true`.
    pub fn record_outcome(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        _args_hash: u64,
        is_error: bool,
        now_ms: i64,
    ) -> Option<SessionGuardViolation> {
        if !self.config.enabled || session_id.trim().is_empty() {
            return None;
        }
        let window_ms = self.config.window_ms;
        let cooldown_ms = self.config.cooldown_ms.max(1_000);
        let max_consecutive_errors = self.config.max_consecutive_errors;

        let st = self.get_or_insert_state(workspace_id, session_id, now_ms);
        st.prune(now_ms, window_ms);

        if !is_error {
            st.consecutive_errors = 0;
            st.last_error_ts_ms = None;
            return None;
        }

        st.consecutive_errors = st.consecutive_errors.saturating_add(1);
        st.last_error_ts_ms = Some(now_ms);

        if max_consecutive_errors > 0
            && st.consecutive_errors >= max_consecutive_errors
            && st.tripped.is_none()
        {
            let count = st.consecutive_errors;
            let replan_hint = format!(
                "Tool '{tool_name}' failed {count} times consecutively. Stop retrying the same approach, diagnose the root cause from the error output, and re-plan with different arguments or tools."
            );
            let tripped_until_ms = now_ms.saturating_add(cooldown_ms);
            st.tripped = Some(TrippedState {
                reason: SessionGuardReason::ConsecutiveErrors,
                tool: tool_name.to_string(),
                tripped_until_ms,
                replan_hint: replan_hint.clone(),
            });
            st.trip_count = st.trip_count.saturating_add(1);
            let cooldown_u64 = cooldown_ms as u64;
            return Some(SessionGuardViolation {
                code: SessionGuardReason::ConsecutiveErrors
                    .error_code()
                    .to_string(),
                reason: SessionGuardReason::ConsecutiveErrors,
                tool: tool_name.to_string(),
                replan_hint,
                cooldown_remaining_ms: cooldown_u64,
                retry_after_ms: cooldown_u64,
                newly_tripped: true,
                message: format!(
                    "runaway error loop detected: {count} consecutive tool errors (last tool: '{tool_name}')"
                ),
            });
        }

        None
    }

    /// Inspect current circuit-breaker and quota status for `(workspace_id, session_id)`.
    pub fn inspect_session(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        now_ms: i64,
    ) -> SessionBreakerStatus {
        let key = (workspace_id.to_string(), session_id.to_string());
        let window_ms = self.config.window_ms;
        if let Some(st) = self.sessions.get_mut(&key) {
            st.prune(now_ms, window_ms);
            st.to_status(now_ms)
        } else {
            SessionBreakerStatus::healthy()
        }
    }

    /// Manually reset a session's circuit breaker and sliding windows (operator action).
    /// Returns `true` if the session was tracked and reset.
    pub fn reset_session(&mut self, workspace_id: &str, session_id: &str) -> bool {
        let key = (workspace_id.to_string(), session_id.to_string());
        if let Some(st) = self.sessions.get_mut(&key) {
            st.reset_breaker();
            true
        } else {
            false
        }
    }

    /// Number of currently tracked `(workspace_id, session_id)` entries.
    pub fn tracked_session_count(&self) -> usize {
        self.sessions.len()
    }
}
