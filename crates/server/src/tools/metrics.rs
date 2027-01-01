use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use super::ToolRuntime;

/// Basic telemetry (T-1.7).
#[derive(Default)]
pub struct Metrics {
    pub tools_total: AtomicU64,
    pub tools_succeeded: AtomicU64,
    pub tools_failed: AtomicU64,
    /// `tool_calls` status persistence failures — NFR-4 requires every
    /// request to end in an explicit status; a spike in this counter = alarm.
    pub persist_errors: AtomicU64,
}

impl Metrics {
    pub fn snapshot(&self, queue_depth: usize) -> Value {
        json!({
            "tools_total": self.tools_total.load(Ordering::Relaxed),
            "tools_succeeded": self.tools_succeeded.load(Ordering::Relaxed),
            "tools_failed": self.tools_failed.load(Ordering::Relaxed),
            "persist_errors": self.persist_errors.load(Ordering::Relaxed),
            "queue_depth": queue_depth,
        })
    }
}

/// Per-tool metrics for observability aggregation (T-4.10).
#[derive(Debug, Default, Clone)]
pub struct ToolStat {
    pub calls: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
}

/// Per-model SRP violation and waiver counts (`T-43.7`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SrpModelMetrics {
    pub violations: u64,
    pub waivers: u64,
}

/// Metrics isolated per workspace (T-3.9, T-4.10, T-43.7).
#[derive(Debug, Default, Clone)]
pub struct WorkspaceMetrics {
    pub tools_total: u64,
    pub tools_succeeded: u64,
    pub tools_failed: u64,
    pub timed_out: u64,
    pub expired: u64,
    pub cancelled: u64,
    pub policy_denied: u64,
    pub quota_exceeded: u64,
    pub circuit_trips: u64,
    pub claim_capability_rejections: u64,
    pub srp_violations: u64,
    pub srp_waivers: u64,
    pub srp_by_model: HashMap<String, SrpModelMetrics>,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
    pub patch_ops: u64,
    pub total_patch_bytes: u64,
    pub total_target_file_bytes: u64,
    pub by_tool: HashMap<String, ToolStat>,
}

impl ToolRuntime {
    /// Record completed tool execution duration and estimated token/cost analytics (F18: T-18.2, T-18.3).
    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_usage_analytics(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_key: &str,
        input_bytes: usize,
        output_bytes: usize,
        delta_saved_bytes: u64,
        duration_ms: u64,
        now_ms: i64,
    ) {
        {
            let mut tracker = mcp_studio_core::lock(&self.quotas);
            tracker.record_execution_ms(workspace_id, duration_ms, now_ms);
        }
        let input_tokens = mcp_studio_core::policy::estimate_tokens(input_bytes);
        let output_tokens = mcp_studio_core::policy::estimate_tokens(output_bytes);
        let delta_saved_tokens = delta_saved_bytes / 4;
        let bucket = mcp_studio_core::policy::utc_bucket_day(now_ms);

        let cfg = match self.cached_quotas(workspace_id) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "warn: failed to load workspace quotas for analytics (workspace_id={workspace_id}): {e}"
                );
                std::sync::Arc::new(Default::default())
            }
        };
        let cost_micros =
            mcp_studio_core::policy::estimate_cost_micros(input_tokens, output_tokens, &cfg);
        let write_res = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::workspaces::record_token_usage(
                db.conn(),
                workspace_id,
                agent_id,
                session_key,
                &bucket,
                input_tokens,
                output_tokens,
                delta_saved_tokens,
                cost_micros,
                now_ms,
            )
        };
        match write_res {
            Ok(()) => {
                self.record_daily_tokens_flushed(
                    workspace_id,
                    &bucket,
                    input_tokens.saturating_add(output_tokens),
                );
            }
            Err(_) => {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                self.invalidate_daily_tokens(workspace_id);
            }
        }
    }

    pub fn metrics_for(&self, workspace_id: &str) -> WorkspaceMetrics {
        let guard = mcp_studio_core::lock(&self.ws_metrics);
        guard.get(workspace_id).cloned().unwrap_or_default()
    }

    pub(super) fn record_ws_metric(
        &self,
        workspace_id: &str,
        f: impl FnOnce(&mut WorkspaceMetrics),
    ) {
        let mut guard = mcp_studio_core::lock(&self.ws_metrics);
        f(guard.entry(workspace_id.to_string()).or_default());
    }
}
