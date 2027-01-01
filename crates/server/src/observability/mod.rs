//! Observability, audit trail, live SSE stream, and headless TUI snapshot
//! (F4d: T-4.10–T-4.13; docs/control-plane-api.md §5.8, features/observability.md).

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::Level;
use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::logging::is_sensitive_key;
use crate::tools;
use mcp_studio_storage::accounts::{self, AuditFilter};
use mcp_studio_storage::operations::{self, OperationError};
use mcp_studio_storage::workspaces;

#[cfg(test)]
mod tests;

/// Recursively redact all sensitive keys in audit/log JSON metadata (T-4.11).
pub fn redact_json_value(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *val = Value::String("[REDACTED]".to_string());
                } else {
                    redact_json_value(val);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn parse_and_redact_meta(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(mut v) => {
            redact_json_value(&mut v);
            v
        }
        Err(_) => json!({}),
    }
}

fn ensure_workspace(state: &SharedState, id: &str) -> Result<workspaces::Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    workspaces::get(conn.conn(), id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

// ---------------------------------------------------------------- T-4.10 Metrics / Queue / Tools / Logs

/// `GET /api/v1/workspaces/{id}/metrics`
pub async fn workspace_metrics(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let m = state.runtime.metrics_for(&ws.id);
    let completed = m.tools_succeeded.saturating_add(m.tools_failed);
    let avg_latency_ms = m.total_latency_ms.checked_div(completed).unwrap_or(0);

    let by_tool: Vec<Value> = m
        .by_tool
        .iter()
        .map(|(name, st)| {
            let avg = st.total_latency_ms.checked_div(st.calls).unwrap_or(0);
            json!({
                "tool": name,
                "calls": st.calls,
                "succeeded": st.succeeded,
                "failed": st.failed,
                "avg_latency_ms": avg,
                "max_latency_ms": st.max_latency_ms,
            })
        })
        .collect();

    let today_bucket = mcp_studio_core::policy::utc_bucket_day(now);
    let (
        rt,
        total_calls_db,
        failed_calls_db,
        frozen_tickets,
        unfinished_tickets,
        active_sessions,
        quotas,
        token_analytics,
        persisted_srp_violations,
        persisted_srp_waivers,
        persisted_srp_by_model,
    ) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let c = conn.conn();
        let metrics_db_err = |ctx: &str, err: String| {
            state.control.logger.error(
                ctx,
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &err),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        };
        let rt = workspaces::get_runtime(c, &ws.id).map_err(|e| {
            metrics_db_err(
                "failed to read workspace runtime for metrics",
                e.to_string(),
            )
        })?;
        let total_db: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE workspace_id = ?1",
                params![ws.id],
                |r| r.get(0),
            )
            .map_err(|e| metrics_db_err("failed to count tool_calls for metrics", e.to_string()))?;
        let failed_db: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE workspace_id = ?1 AND state IN ('failed','timed_out','expired','cancelled')",
                params![ws.id],
                |r| r.get(0),
            )
            .map_err(|e| metrics_db_err("failed to count failed tool_calls for metrics", e.to_string()))?;
        let frozen: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tickets WHERE workspace_id = ?1 AND plan_frozen = 1",
                params![ws.id],
                |r| r.get(0),
            )
            .map_err(|e| {
                metrics_db_err("failed to count frozen tickets for metrics", e.to_string())
            })?;
        let unfinished: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tickets WHERE workspace_id = ?1 AND state = 'unfinished'",
                params![ws.id],
                |r| r.get(0),
            )
            .map_err(|e| {
                metrics_db_err(
                    "failed to count unfinished tickets for metrics",
                    e.to_string(),
                )
            })?;
        let sessions_n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > ?1",
                params![now],
                |r| r.get(0),
            )
            .map_err(|e| {
                metrics_db_err("failed to count active sessions for metrics", e.to_string())
            })?;
        let quotas = workspaces::get_quotas(c, &ws.id).map_err(|e| {
            metrics_db_err("failed to read workspace quotas for metrics", e.to_string())
        })?;
        let token_analytics =
            workspaces::get_token_analytics(c, &ws.id, &today_bucket).map_err(|e| {
                metrics_db_err("failed to read token analytics for metrics", e.to_string())
            })?;
        let mut srp_v_db = 0u64;
        let mut srp_w_db = 0u64;
        let mut srp_models_db: std::collections::BTreeMap<String, (u64, u64)> =
            std::collections::BTreeMap::new();
        let mut srp_stmt = c
            .prepare(
                "SELECT action, metadata_json FROM audit_log
                 WHERE workspace_id = ?1 AND action IN ('srp.violation', 'srp.waiver_applied')",
            )
            .map_err(|e| metrics_db_err("failed to query SRP audit metrics", e.to_string()))?;
        let srp_rows = srp_stmt
            .query_map(params![ws.id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| metrics_db_err("failed to iterate SRP audit metrics", e.to_string()))?;
        for row in srp_rows {
            let (action, meta_raw) =
                row.map_err(|e| metrics_db_err("failed to read SRP audit row", e.to_string()))?;
            let model_key = match serde_json::from_str::<Value>(&meta_raw) {
                Ok(v) => v
                    .get("model_key")
                    .and_then(|mk| mk.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| "unknown".to_string()),
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, Ordering::Relaxed);
                    state.control.logger.warn(
                        "corrupt SRP audit metadata_json while aggregating metrics",
                        &[
                            crate::logging::field("workspace_id", &ws.id),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    "unknown".to_string()
                }
            };
            let entry = srp_models_db.entry(model_key).or_insert((0, 0));
            if action == "srp.violation" {
                srp_v_db = srp_v_db.saturating_add(1);
                entry.0 = entry.0.saturating_add(1);
            } else if action == "srp.waiver_applied" {
                srp_w_db = srp_w_db.saturating_add(1);
                entry.1 = entry.1.saturating_add(1);
            }
        }
        (
            rt,
            total_db,
            failed_db,
            frozen,
            unfinished,
            sessions_n,
            quotas,
            token_analytics,
            srp_v_db,
            srp_w_db,
            srp_models_db,
        )
    };

    let (srp_mode, _) =
        crate::workspaces_api::read_workspace_srp_gate_mode(&ws.project_dir, &ws.knowledge_dir);
    let mut merged_models: std::collections::BTreeMap<String, (u64, u64)> = persisted_srp_by_model;
    for (mk, sm) in &m.srp_by_model {
        let entry = merged_models.entry(mk.clone()).or_insert((0, 0));
        entry.0 = entry.0.max(sm.violations);
        entry.1 = entry.1.max(sm.waivers);
    }
    let srp_by_model: Vec<Value> = merged_models
        .into_iter()
        .map(|(model_key, (violations, waivers))| {
            json!({
                "model_key": model_key,
                "violations": violations,
                "waivers": waivers,
            })
        })
        .collect();

    Ok(Json(json!({
        "data": {
            "workspace_id": ws.id,
            "slug": ws.slug,
            "queue": {
                "depth": state.runtime.queue_depth(),
                "persisted_total": total_calls_db,
                "persisted_failed": failed_calls_db,
            },
            "tools": {
                "total": m.tools_total,
                "succeeded": m.tools_succeeded,
                "failed": m.tools_failed,
                "avg_latency_ms": avg_latency_ms,
                "max_latency_ms": m.max_latency_ms,
                "by_tool": by_tool,
            },
            "failures": {
                "timed_out": m.timed_out,
                "expired": m.expired,
                "cancelled": m.cancelled,
                "policy_denied": m.policy_denied,
                "quota_exceeded": m.quota_exceeded,
                "circuit_trips": m.circuit_trips,
                "claim_capability_rejections": m.claim_capability_rejections,
                "persist_errors": state.runtime.metrics.persist_errors.load(std::sync::atomic::Ordering::Relaxed),
            },
            "conflicts": {
                "frozen_tickets": frozen_tickets,
                "unfinished_tickets": unfinished_tickets,
            },
            "delta_efficiency": {
                "patch_ops": m.patch_ops,
                "avg_patch_bytes": m.total_patch_bytes.checked_div(m.patch_ops).unwrap_or(0),
                "avg_target_file_bytes": m.total_target_file_bytes.checked_div(m.patch_ops).unwrap_or(0),
                "delta_efficiency_ratio": if m.total_target_file_bytes > 0 {
                    let saved = m.total_target_file_bytes.saturating_sub(m.total_patch_bytes);
                    ((saved as f64 / m.total_target_file_bytes as f64) * 10_000.0).round() / 10_000.0
                } else {
                    0.0
                },
                "estimated_tokens_saved": m.total_target_file_bytes.saturating_sub(m.total_patch_bytes) / 4,
            },
            "control_plane": {
                "status": rt.as_ref().map(|r| r.status.as_str()).unwrap_or("stopped"),
                "preferred_port": ws.preferred_port,
                "actual_port": rt.as_ref().and_then(|r| r.actual_port),
                "active_dashboard_sessions": active_sessions,
            },
            "quotas": quotas,
            "token_analytics": token_analytics,
            "srp": {
                "mode": srp_mode.as_str(),
                "violations": m.srp_violations.max(persisted_srp_violations),
                "waivers": m.srp_waivers.max(persisted_srp_waivers),
                "runtime_violations": m.srp_violations,
                "runtime_waivers": m.srp_waivers,
                "persisted_violations": persisted_srp_violations,
                "persisted_waivers": persisted_srp_waivers,
                "by_model": srp_by_model,
            },
            "proxy": state.control.proxy.workspace_metrics_json(&state, &ws.id),
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------------------
// Prometheus Text Exposition & HMAC-SHA256 Webhooks (F18: T-18.4)
// ---------------------------------------------------------------------------

fn prom_escape_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// `GET /api/v1/metrics/prometheus` — Prometheus text exposition (`0.0.4`) with bounded label cardinality.
pub async fn prometheus_metrics(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let today_bucket = mcp_studio_core::policy::utc_bucket_day(now);
    let active_ws = state.control.supervisor.list_active().len();
    let queue_depth = state.runtime.queue_depth();
    let persist_errors = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    let dropped_logs = state.control.logger.dropped_logs();
    let dropped_traces = state.control.request_traces.dropped_traces();

    let ws_rows = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let list = workspaces::list(db.conn()).map_err(|e| {
            state.control.logger.error(
                "failed to list workspaces for prometheus metrics",
                &[crate::logging::field("error", &e.to_string())],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let mut rows = Vec::with_capacity(list.len());
        for ws in list {
            let analytics = workspaces::get_token_analytics(db.conn(), &ws.id, &today_bucket)
                .map_err(|e| {
                    state.control.logger.error(
                        "failed to read token analytics for prometheus metrics",
                        &[
                            crate::logging::field("workspace_id", &ws.id),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    )
                })?;
            rows.push((ws.id, ws.slug, analytics));
        }
        rows
    };

    let mut out = String::with_capacity(2048);
    out.push_str("# HELP mcp_studio_workspaces_total Total configured workspaces.\n");
    out.push_str("# TYPE mcp_studio_workspaces_total gauge\n");
    out.push_str(&format!("mcp_studio_workspaces_total {}\n", ws_rows.len()));

    out.push_str("# HELP mcp_studio_workspaces_active Currently running workspace listeners.\n");
    out.push_str("# TYPE mcp_studio_workspaces_active gauge\n");
    out.push_str(&format!("mcp_studio_workspaces_active {active_ws}\n"));

    out.push_str(
        "# HELP mcp_studio_queue_depth Current pending items in the tool execution queue.\n",
    );
    out.push_str("# TYPE mcp_studio_queue_depth gauge\n");
    out.push_str(&format!("mcp_studio_queue_depth {queue_depth}\n"));

    out.push_str(
        "# HELP mcp_studio_persist_errors_total Persistence errors recorded by runtime.\n",
    );
    out.push_str("# TYPE mcp_studio_persist_errors_total counter\n");
    out.push_str(&format!(
        "mcp_studio_persist_errors_total {persist_errors}\n"
    ));

    out.push_str(
        "# HELP mcp_studio_logger_dropped_logs_total Log lines dropped when the bounded async writer channel was full or unavailable.\n",
    );
    out.push_str("# TYPE mcp_studio_logger_dropped_logs_total counter\n");
    out.push_str(&format!(
        "mcp_studio_logger_dropped_logs_total {dropped_logs}\n"
    ));

    out.push_str(
        "# HELP mcp_studio_trace_dropped_total Async HTTP trace jobs dropped due to queue limits, shutdown, or memory pressure.\n",
    );
    out.push_str("# TYPE mcp_studio_trace_dropped_total counter\n");
    out.push_str(&format!(
        "mcp_studio_trace_dropped_total {dropped_traces}\n"
    ));

    let res = state.runtime.governor.snapshot();
    let eff_workers = state.runtime.effective_worker_limit();
    out.push_str(
        "# HELP mcp_studio_resource_pressure_level Current resource pressure tier (0=normal, 1=tight, 2=contention, 3=critical).\n",
    );
    out.push_str("# TYPE mcp_studio_resource_pressure_level gauge\n");
    out.push_str(&format!(
        "mcp_studio_resource_pressure_level {}\n",
        res.pressure_level.as_u8()
    ));

    out.push_str("# HELP mcp_studio_memory_rss_bytes Process resident set size in bytes.\n");
    out.push_str("# TYPE mcp_studio_memory_rss_bytes gauge\n");
    out.push_str(&format!("mcp_studio_memory_rss_bytes {}\n", res.rss_bytes));

    out.push_str(
        "# HELP mcp_studio_memory_soft_ceiling_bytes Soft RAM reclaim ceiling in bytes (default 75% of available pool).\n",
    );
    out.push_str("# TYPE mcp_studio_memory_soft_ceiling_bytes gauge\n");
    out.push_str(&format!(
        "mcp_studio_memory_soft_ceiling_bytes {}\n",
        res.soft_ceiling_bytes
    ));

    out.push_str(
        "# HELP mcp_studio_memory_hard_ceiling_bytes Hard never-exceed RAM ceiling in bytes (default 80% of available pool).\n",
    );
    out.push_str("# TYPE mcp_studio_memory_hard_ceiling_bytes gauge\n");
    out.push_str(&format!(
        "mcp_studio_memory_hard_ceiling_bytes {}\n",
        res.hard_ceiling_bytes
    ));

    out.push_str(
        "# HELP mcp_studio_memory_floor_bytes Minimum survival RAM floor in bytes (never 0).\n",
    );
    out.push_str("# TYPE mcp_studio_memory_floor_bytes gauge\n");
    out.push_str(&format!(
        "mcp_studio_memory_floor_bytes {}\n",
        res.floor_bytes
    ));

    out.push_str(
        "# HELP mcp_studio_memory_budget_effective_bytes Active dynamic managed RAM budget in bytes.\n",
    );
    out.push_str("# TYPE mcp_studio_memory_budget_effective_bytes gauge\n");
    out.push_str(&format!(
        "mcp_studio_memory_budget_effective_bytes {}\n",
        res.effective_budget_bytes
    ));

    out.push_str(
        "# HELP mcp_studio_memory_claimed_bytes Currently reserved bytes held by active MemoryClaimGuard instances.\n",
    );
    out.push_str("# TYPE mcp_studio_memory_claimed_bytes gauge\n");
    out.push_str(&format!(
        "mcp_studio_memory_claimed_bytes {}\n",
        res.claimed_bytes
    ));

    out.push_str(
        "# HELP mcp_studio_worker_concurrency_effective Active queue worker concurrency limit after CPU/RAM degradation (always >= 1).\n",
    );
    out.push_str("# TYPE mcp_studio_worker_concurrency_effective gauge\n");
    out.push_str(&format!(
        "mcp_studio_worker_concurrency_effective {eff_workers}\n"
    ));

    out.push_str(
        "# HELP mcp_studio_memory_reclaim_events_total Total cooperative memory reclaim events executed.\n",
    );
    out.push_str("# TYPE mcp_studio_memory_reclaim_events_total counter\n");
    out.push_str(&format!(
        "mcp_studio_memory_reclaim_events_total {}\n",
        res.reclaim_events_total
    ));

    out.push_str(
        "# HELP mcp_studio_memory_claim_retries_total Total memory claim retry attempts executed.\n",
    );
    out.push_str("# TYPE mcp_studio_memory_claim_retries_total counter\n");
    out.push_str(&format!(
        "mcp_studio_memory_claim_retries_total {}\n",
        res.claim_retries_total
    ));

    out.push_str(
        "# HELP mcp_studio_memory_claim_rejected_total Total memory claims rejected under memory pressure.\n",
    );
    out.push_str("# TYPE mcp_studio_memory_claim_rejected_total counter\n");
    out.push_str(&format!(
        "mcp_studio_memory_claim_rejected_total {}\n",
        res.claim_rejected_total
    ));

    out.push_str(
        "# HELP mcp_studio_workspace_tool_calls_total Tool calls executed per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_tool_calls_total counter\n");
    out.push_str(
        "# HELP mcp_studio_workspace_tool_errors_total Failed tool calls per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_tool_errors_total counter\n");
    out.push_str(
        "# HELP mcp_studio_workspace_policy_denied_total Policy-denied tool calls per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_policy_denied_total counter\n");
    out.push_str("# HELP mcp_studio_workspace_quota_exceeded_total Quota-rejected tool calls per workspace.\n");
    out.push_str("# TYPE mcp_studio_workspace_quota_exceeded_total counter\n");
    out.push_str("# HELP mcp_studio_workspace_circuit_trips_total Agent runaway loop circuit breaker trips per workspace.\n");
    out.push_str("# TYPE mcp_studio_workspace_circuit_trips_total counter\n");
    out.push_str("# HELP mcp_studio_claim_capability_rejections_total Ticket claim rejections caused by capability, manifest, expertise, environment, or track-record rules per workspace.\n");
    out.push_str("# TYPE mcp_studio_claim_capability_rejections_total counter\n");
    out.push_str(
        "# HELP mcp_studio_workspace_srp_violations_total SRP gate rejections recorded per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_srp_violations_total counter\n");
    out.push_str(
        "# HELP mcp_studio_workspace_srp_waivers_total Scoped SRP waivers applied per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_srp_waivers_total counter\n");
    out.push_str(
        "# HELP mcp_studio_workspace_tokens_total Estimated input+output tokens per workspace.\n",
    );
    out.push_str("# TYPE mcp_studio_workspace_tokens_total counter\n");
    out.push_str("# HELP mcp_studio_workspace_delta_saved_tokens_total Estimated tokens saved via AST delta edits.\n");
    out.push_str("# TYPE mcp_studio_workspace_delta_saved_tokens_total counter\n");
    out.push_str("# HELP mcp_studio_workspace_estimated_cost_micros_total Estimated token cost in micro-USD per workspace.\n");
    out.push_str("# TYPE mcp_studio_workspace_estimated_cost_micros_total counter\n");

    for (ws_id, slug, analytics) in ws_rows {
        let m = state.runtime.metrics_for(&ws_id);
        let lbl = prom_escape_label(&slug);
        out.push_str(&format!(
            "mcp_studio_workspace_tool_calls_total{{workspace=\"{lbl}\"}} {}\n",
            m.tools_total
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_tool_errors_total{{workspace=\"{lbl}\"}} {}\n",
            m.tools_failed
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_policy_denied_total{{workspace=\"{lbl}\"}} {}\n",
            m.policy_denied
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_srp_violations_total{{workspace=\"{lbl}\"}} {}\n",
            m.srp_violations
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_srp_waivers_total{{workspace=\"{lbl}\"}} {}\n",
            m.srp_waivers
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_quota_exceeded_total{{workspace=\"{lbl}\"}} {}\n",
            m.quota_exceeded
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_circuit_trips_total{{workspace=\"{lbl}\"}} {}\n",
            m.circuit_trips
        ));
        out.push_str(&format!(
            "mcp_studio_claim_capability_rejections_total{{workspace=\"{lbl}\"}} {}\n",
            m.claim_capability_rejections
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_tokens_total{{workspace=\"{lbl}\"}} {}\n",
            analytics.totals.total_tokens
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_delta_saved_tokens_total{{workspace=\"{lbl}\"}} {}\n",
            analytics.totals.delta_saved_tokens
        ));
        out.push_str(&format!(
            "mcp_studio_workspace_estimated_cost_micros_total{{workspace=\"{lbl}\"}} {}\n",
            analytics.totals.estimated_cost_micros
        ));
    }

    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response())
}

#[derive(Deserialize, Default)]
pub struct WebhooksQuery {
    pub workspace_id: Option<String>,
}

#[derive(Deserialize)]
pub struct WebhookCreateBody {
    #[serde(default)]
    pub workspace_id: Option<String>,
    pub url: String,
    #[serde(default = "default_webhook_events")]
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Write-only signing secret for HMAC-SHA256 (`X-Mcp-Studio-Signature-256`).
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Deserialize)]
pub struct WebhookPatchBody {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub events: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Write-only: empty string removes signing secret, non-empty replaces it.
    #[serde(default)]
    pub secret: Option<String>,
}

fn default_webhook_events() -> Vec<String> {
    vec![
        "workspace.error".into(),
        "ticket.frozen".into(),
        "plan.promoted".into(),
        "quota.exceeded".into(),
        "session.circuit_tripped".into(),
        "contract.upstream_changed".into(),
        "dispute.opened".into(),
        "dispute.resolved".into(),
        "dispute.escalated".into(),
    ]
}

fn default_true() -> bool {
    true
}

fn webhook_json(rec: &mcp_studio_storage::webhooks::WebhookRecord, has_secret: bool) -> Value {
    json!({
        "id": rec.id,
        "workspace_id": rec.workspace_id,
        "url": rec.url,
        "events": rec.events,
        "enabled": rec.enabled,
        "has_secret": has_secret,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
    })
}

fn map_webhook_err(e: mcp_studio_storage::webhooks::WebhookError) -> ApiError {
    use mcp_studio_storage::webhooks::WebhookError;
    match e {
        WebhookError::InvalidEvents(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_events",
            "webhook events list is empty or contains an unsupported event",
        ),
        WebhookError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "webhook not found")
        }
        WebhookError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "webhook database error",
        ),
    }
}

/// `GET /api/v1/webhooks`
pub async fn webhooks_list(
    State(state): State<SharedState>,
    Query(q): Query<WebhooksQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items: Vec<Value> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let list = mcp_studio_storage::webhooks::list(db.conn(), q.workspace_id.as_deref())
            .map_err(map_webhook_err)?;
        list.iter()
            .map(|rec| {
                let has_sec = mcp_studio_storage::secrets::has_secret(
                    db.conn(),
                    mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                    &rec.id,
                    mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                )
                .unwrap_or(false);
                webhook_json(rec, has_sec)
            })
            .collect()
    };
    Ok(Json(json!({ "data": items })).into_response())
}

/// `POST /api/v1/webhooks`
pub async fn webhooks_create(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebhookCreateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let policy = state.runtime.ssrf_policy();
    if mcp_studio_core::proxy::validate_upstream_url(&body.url, policy).is_err() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsafe_webhook_url",
            "webhook URL is rejected by the SSRF policy",
        ));
    }
    if let Some(ref ws_id) = body.workspace_id {
        ensure_workspace(&state, ws_id)?;
    }

    let (rec, has_sec) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let secret_kv = if body.secret.as_deref().is_some_and(|s| !s.is_empty()) {
            Some(
                mcp_studio_storage::secrets::current_key_version(db.conn()).map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to read current key_version",
                    )
                })?,
            )
        } else {
            None
        };
        let rec = mcp_studio_storage::webhooks::create(
            db.conn(),
            body.workspace_id.as_deref(),
            &body.url,
            &body.events,
            body.enabled,
            now,
        )
        .map_err(map_webhook_err)?;

        let mut has_sec = false;
        if let (Some(sec), Some(kv)) = (&body.secret, secret_kv) {
            mcp_studio_storage::secrets::put_secret(
                db.conn(),
                &state.runtime.master_key.key,
                kv,
                mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                &rec.id,
                mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                sec.as_bytes(),
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to store encrypted webhook secret",
                )
            })?;
            has_sec = true;
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "webhook.create",
            Some("webhook"),
            Some(&rec.id),
            now,
        );
        (rec, has_sec)
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": webhook_json(&rec, has_sec) })),
    )
        .into_response())
}

/// `PATCH /api/v1/webhooks/{id}`
pub async fn webhooks_patch(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebhookPatchBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    if let Some(ref url) = body.url {
        let policy = state.runtime.ssrf_policy();
        if mcp_studio_core::proxy::validate_upstream_url(url, policy).is_err() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsafe_webhook_url",
                "webhook URL is rejected by the SSRF policy",
            ));
        }
    }

    let (rec, has_sec) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let secret_kv = if body.secret.as_deref().is_some_and(|s| !s.is_empty()) {
            Some(
                mcp_studio_storage::secrets::current_key_version(db.conn()).map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to read current key_version",
                    )
                })?,
            )
        } else {
            None
        };
        let rec = mcp_studio_storage::webhooks::update(
            db.conn(),
            &id,
            body.url.as_deref(),
            body.events.as_deref(),
            body.enabled,
            now,
        )
        .map_err(map_webhook_err)?;

        if let Some(ref sec) = body.secret {
            if sec.is_empty() {
                mcp_studio_storage::secrets::delete_secret(
                    db.conn(),
                    mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                    &rec.id,
                    mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to remove webhook secret",
                    )
                })?;
            } else if let Some(kv) = secret_kv {
                mcp_studio_storage::secrets::put_secret(
                    db.conn(),
                    &state.runtime.master_key.key,
                    kv,
                    mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                    &rec.id,
                    mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                    sec.as_bytes(),
                    now,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to save webhook secret",
                    )
                })?;
            }
        }
        let has_sec = mcp_studio_storage::secrets::has_secret(
            db.conn(),
            mcp_studio_storage::secrets::SecretOwnerType::Webhook,
            &rec.id,
            mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
        )
        .unwrap_or(false);
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "webhook.update",
            Some("webhook"),
            Some(&rec.id),
            now,
        );
        (rec, has_sec)
    };

    Ok(Json(json!({ "data": webhook_json(&rec, has_sec) })).into_response())
}

/// `DELETE /api/v1/webhooks/{id}`
pub async fn webhooks_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let deleted = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ok = mcp_studio_storage::webhooks::delete_with_secret(db.conn(), &id)
            .map_err(map_webhook_err)?;
        if ok {
            let uid = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                db.conn(),
                "user",
                Some(&uid),
                "webhook.delete",
                Some("webhook"),
                Some(&id),
                now,
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "webhook not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/webhooks/{id}/test` — send a signed `webhook.test` delivery with retry backoff.
pub async fn webhooks_test(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (rec, secret_bytes) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let rec = mcp_studio_storage::webhooks::get(db.conn(), &id)
            .map_err(map_webhook_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "webhook not found")
            })?;
        let sec = mcp_studio_storage::secrets::get_secret(
            db.conn(),
            &state.runtime.master_key.key,
            mcp_studio_storage::secrets::SecretOwnerType::Webhook,
            &rec.id,
            mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
        )
        .map_err(|e| {
            state.control.logger.error(
                "failed to decrypt webhook secret for test delivery",
                &[
                    crate::logging::field("webhook_id", &rec.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret_decrypt_failed",
                "failed to decrypt webhook signing secret",
            )
        })?
        .map(|z| z.to_vec());
        (rec, sec)
    };

    let delivery_id = format!("test-{now}");
    let payload = json!({
        "event": "webhook.test",
        "webhook_id": rec.id,
        "workspace_id": rec.workspace_id,
        "ts_ms": now,
    })
    .to_string();
    let policy = state.runtime.ssrf_policy();
    let url = rec.url.clone();
    let del_bg = delivery_id.clone();

    let res = tokio::task::spawn_blocking(move || {
        crate::outbound::deliver_webhook_with_retry(
            &url,
            "webhook.test",
            &del_bg,
            &payload,
            secret_bytes.as_deref(),
            policy,
            3,
            50,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "webhook test worker failed",
        )
    })?;

    match res {
        Ok(out) => Ok(Json(json!({
            "data": {
                "ok": true,
                "delivery_id": delivery_id,
                "http_status": out.status,
                "attempts": out.attempts,
            }
        }))
        .into_response()),
        Err(crate::outbound::OutboundError::UnsafeUrl(_)) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsafe_webhook_url",
            "webhook target blocked by SSRF policy",
        )),
        Err(e) => Ok(Json(json!({
            "data": {
                "ok": false,
                "delivery_id": delivery_id,
                "error": e.to_string(),
            }
        }))
        .into_response()),
    }
}

/// Asynchronously dispatch all matching enabled webhooks for a critical event.
const MAX_CONCURRENT_WEBHOOK_DELIVERIES: usize = 16;
const MAX_TRACKED_WEBHOOK_TASKS: usize = 256;

/// Summary returned by [`WebhookDispatcher::drain`] on graceful shutdown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WebhookDrainReport {
    pub completed: usize,
    pub timed_out: usize,
    pub failed: usize,
}

/// Tracks active asynchronous webhook delivery tasks with bounded concurrency
/// and graceful shutdown draining so in-flight retries are not silently dropped (AUD-P2-01).
pub struct WebhookDispatcher {
    concurrency: Arc<tokio::sync::Semaphore>,
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    shutting_down: std::sync::atomic::AtomicBool,
}

impl Default for WebhookDispatcher {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_WEBHOOK_DELIVERIES)
    }
}

impl WebhookDispatcher {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            concurrency: Arc::new(tokio::sync::Semaphore::new(max_concurrent.max(1))),
            tasks: std::sync::Mutex::new(Vec::new()),
            shutting_down: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn spawn_tracked<F>(
        &self,
        logger: &Arc<crate::logging::Logger>,
        context: &str,
        fut: F,
    ) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.shutting_down.load(Ordering::Acquire) {
            logger.warn(
                "skipping webhook dispatch during shutdown",
                &[crate::logging::field("context", context)],
            );
            return false;
        }
        let mut guard = mcp_studio_core::lock(&self.tasks);
        guard.retain(|h| !h.is_finished());
        if guard.len() >= MAX_TRACKED_WEBHOOK_TASKS {
            logger.warn(
                "webhook task tracker at capacity; shedding dispatch",
                &[
                    crate::logging::field("context", context),
                    crate::logging::int_field("tracked", guard.len() as i64),
                ],
            );
            return false;
        }
        let permit_pool = self.concurrency.clone();
        let logger_clone = logger.clone();
        let ctx = context.to_string();
        let handle = tokio::spawn(async move {
            match permit_pool.acquire_owned().await {
                Ok(_permit) => fut.await,
                Err(_) => {
                    logger_clone.warn(
                        "webhook concurrency semaphore closed before dispatch",
                        &[crate::logging::field("context", &ctx)],
                    );
                }
            }
        });
        guard.push(handle);
        true
    }

    /// Stop accepting new webhook dispatches and wait up to `timeout` for all
    /// in-flight deliveries/retries to finish before aborting stragglers.
    pub async fn drain(
        &self,
        timeout: std::time::Duration,
        logger: &crate::logging::Logger,
    ) -> WebhookDrainReport {
        self.shutting_down.store(true, Ordering::Release);
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = mcp_studio_core::lock(&self.tasks);
            std::mem::take(&mut *guard)
        };
        let mut report = WebhookDrainReport::default();
        if handles.is_empty() {
            return report;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        for mut handle in handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                if handle.is_finished() {
                    match handle.await {
                        Ok(()) => report.completed += 1,
                        Err(e) => {
                            report.failed += 1;
                            logger.error(
                                "tracked webhook task failed during drain",
                                &[crate::logging::field("error", &e.to_string())],
                            );
                        }
                    }
                } else {
                    handle.abort();
                    report.timed_out += 1;
                }
                continue;
            }
            match tokio::time::timeout(remaining, &mut handle).await {
                Ok(Ok(())) => report.completed += 1,
                Ok(Err(e)) => {
                    report.failed += 1;
                    logger.error(
                        "tracked webhook task failed during drain",
                        &[crate::logging::field("error", &e.to_string())],
                    );
                }
                Err(_) => {
                    handle.abort();
                    report.timed_out += 1;
                }
            }
        }
        if report.timed_out > 0 || report.failed > 0 {
            logger.warn(
                "webhook drain finished with incomplete tasks",
                &[
                    crate::logging::int_field("completed", report.completed as i64),
                    crate::logging::int_field("timed_out", report.timed_out as i64),
                    crate::logging::int_field("failed", report.failed as i64),
                ],
            );
        }
        report
    }
}

pub fn dispatch_webhooks_for_event(
    state: &SharedState,
    workspace_id: Option<&str>,
    event: &str,
    payload_json: String,
) {
    let now = now_ms();
    let targets: Vec<(String, String, Option<Vec<u8>>)> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let list =
            match mcp_studio_storage::webhooks::list_matching_event(db.conn(), workspace_id, event)
            {
                Ok(v) => v,
                Err(e) => {
                    state.control.logger.error(
                        "failed to query matching webhooks for event",
                        &[
                            crate::logging::field("workspace_id", workspace_id.unwrap_or("*")),
                            crate::logging::field("event", event),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    return;
                }
            };
        list.into_iter()
            .map(|rec| {
                let sec = match mcp_studio_storage::secrets::get_secret(
                    db.conn(),
                    &state.runtime.master_key.key,
                    mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                    &rec.id,
                    mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                ) {
                    Ok(opt) => opt.map(|z| z.to_vec()),
                    Err(e) => {
                        state.control.logger.warn(
                            "failed to load webhook signing secret",
                            &[
                                crate::logging::field("webhook_id", &rec.id),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                        None
                    }
                };
                (rec.id, rec.url, sec)
            })
            .collect()
    };

    if targets.is_empty() {
        return;
    }

    let policy = state.runtime.ssrf_policy();
    let logger = state.control.logger.clone();
    let ev = event.to_string();
    for (wh_id, url, sec) in targets {
        let delivery_id = format!("{wh_id}-{now}");
        let payload_clone = payload_json.clone();
        let ev_clone = ev.clone();
        let logger_clone = logger.clone();
        let wh_id_clone = wh_id.clone();
        let delivery_ctx = delivery_id.clone();
        state
            .control
            .webhooks
            .spawn_tracked(&logger, &delivery_ctx, async move {
                let logger_for_blocking = logger_clone.clone();
                let wh_for_blocking = wh_id_clone.clone();
                let ev_for_blocking = ev_clone.clone();
                let join_res = tokio::task::spawn_blocking(move || {
                    if let Err(e) = crate::outbound::deliver_webhook_with_retry(
                        &url,
                        &ev_for_blocking,
                        &delivery_id,
                        &payload_clone,
                        sec.as_deref(),
                        policy,
                        3,
                        250,
                    ) {
                        logger_for_blocking.warn(
                            "webhook delivery failed",
                            &[
                                crate::logging::field("webhook_id", &wh_for_blocking),
                                crate::logging::field("event", &ev_for_blocking),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                    }
                })
                .await;
                if let Err(join_err) = join_res {
                    logger_clone.error(
                        "webhook delivery blocking task failed",
                        &[
                            crate::logging::field("webhook_id", &wh_id_clone),
                            crate::logging::field("event", &ev_clone),
                            crate::logging::field("error", &join_err.to_string()),
                        ],
                    );
                }
            });
    }
}

/// `GET /api/v1/workspaces/{id}/queue`
pub async fn workspace_queue(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let recent: Vec<Value> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let mut stmt = conn
            .conn()
            .prepare(
                "SELECT id, ticket_id, agent_id, tool_name, state, error_code, created_at, started_at, finished_at
                   FROM tool_calls
                  WHERE workspace_id = ?1
                  ORDER BY created_at DESC
                  LIMIT 50",
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to read queue",
                )
            })?;
        let rows = stmt
            .query_map(params![ws.id], |r| {
                let created: i64 = r.get(6)?;
                let started: Option<i64> = r.get(7)?;
                let finished: Option<i64> = r.get(8)?;
                let wait_ms = started.map(|s| s.saturating_sub(created).max(0));
                let exec_ms = match (started, finished) {
                    (Some(s), Some(f)) => Some(f.saturating_sub(s).max(0)),
                    _ => None,
                };
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "ticket_id": r.get::<_, Option<String>>(1)?,
                    "agent_id": r.get::<_, Option<String>>(2)?,
                    "tool": r.get::<_, String>(3)?,
                    "state": r.get::<_, String>(4)?,
                    "error_code": r.get::<_, Option<String>>(5)?,
                    "wait_ms": wait_ms,
                    "exec_ms": exec_ms,
                    "created_at": created,
                }))
            })
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to read queue",
                )
            })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.map_err(|e| {
                state.control.logger.error(
                    "failed to decode tool_call row for queue view",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to read queue",
                )
            })?);
        }
        items
    };

    let durable_jobs: Vec<Value> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::queue::list_recent(conn.conn(), &ws.id, 50)
            .map_err(|e| {
                state.control.logger.error(
                    "failed to list durable queue jobs",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to read durable jobs",
                )
            })?
            .into_iter()
            .map(|j| {
                json!({
                    "id": j.id,
                    "tool": j.tool_name,
                    "agent_id": j.agent_id,
                    "is_idempotent": j.is_idempotent,
                    "state": j.state,
                    "attempt_count": j.attempt_count,
                    "max_attempts": j.max_attempts,
                    "last_error": j.last_error,
                    "created_at": j.created_at,
                    "updated_at": j.updated_at,
                    "completed_at": j.completed_at,
                })
            })
            .collect()
    };
    let boot_replay = state.runtime.boot_replay_summary().map(|r| {
        json!({
            "policy": r.policy.as_str(),
            "requeued": r.requeued,
            "abandoned": r.abandoned,
            "exhausted": r.exhausted,
            "recovered_at": r.recovered_at,
        })
    });

    Ok(Json(json!({
        "data": {
            "workspace_id": ws.id,
            "depth": state.runtime.queue_depth(),
            "replay_policy": state.runtime.replay_policy().as_str(),
            "boot_replay": boot_replay,
            "recent": recent,
            "durable_jobs": durable_jobs,
        }
    }))
    .into_response())
}

/// `GET /api/v1/workspaces/{id}/tools`
pub async fn workspace_tools(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let list: Vec<Value> = tools::TOOLS
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "required_scope": crate::auth::required_scope(t.name),
                "allowed": state.runtime.is_tool_allowed(&ws.id, t.name),
            })
        })
        .collect();

    Ok(Json(json!({ "data": list })).into_response())
}

#[derive(Deserialize, Default)]
pub struct LogsQuery {
    pub level: Option<String>,
    pub limit: Option<usize>,
}

/// `GET /api/v1/workspaces/{id}/logs?level=warn&limit=200`
pub async fn workspace_logs(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let min_level = q.level.as_deref().and_then(Level::parse);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let entries = state
        .control
        .logger
        .recent_for_workspace(&ws.id, min_level, limit);

    let data: Vec<Value> = entries
        .into_iter()
        .map(|e| {
            let fields: serde_json::Map<String, Value> = e
                .fields
                .into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect();
            json!({
                "ts": e.ts,
                "ts_ms": e.ts_ms,
                "level": e.level.label(),
                "msg": e.msg,
                "fields": fields,
            })
        })
        .collect();

    Ok(Json(json!({ "data": data })).into_response())
}

/// `GET /api/v1/workspaces/{id}/requests` — latest captured HTTP requests (max 20 newest).
pub async fn workspace_requests(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;
    let entries = state.control.request_traces.recent(&ws.id);
    Ok(Json(json!({
        "data": entries,
        "meta": { "max_items": crate::logging::MAX_WORKSPACE_REQUEST_TRACES },
    }))
    .into_response())
}

/// `DELETE /api/v1/workspaces/{id}/requests` — clear captured HTTP request traces for this workspace.
pub async fn workspace_requests_clear(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;
    state.control.request_traces.clear(&ws.id);
    Ok(Json(json!({ "data": { "cleared": true } })).into_response())
}

/// `DELETE /api/v1/operations/{id}` — cancel an operation while it is still `queued`.
pub async fn operations_cancel(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let conn = mcp_studio_core::lock(&state.runtime.db);
    operations::cancel(conn.conn(), &id, now).map_err(|e| match e {
        OperationError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "operation not found")
        }
        OperationError::InvalidState => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "only operations with queued status can be cancelled",
        ),
        OperationError::Busy(_) => {
            ApiError::new(StatusCode::CONFLICT, "workspace_busy", "workspace is busy")
        }
        OperationError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "operation database error",
        ),
    })?;

    Ok(Json(json!({ "data": { "id": id, "state": "cancelled" } })).into_response())
}

// ---------------------------------------------------------------- T-4.11 Audit Trail API

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    pub action: Option<String>,
    pub workspace_id: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

/// `GET /api/v1/audit?action=&workspace_id=&cursor=&limit=`
pub async fn audit_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let page = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::list_audit(
            conn.conn(),
            &AuditFilter {
                action: q.action.as_deref().filter(|s| !s.is_empty()),
                workspace_id: q.workspace_id.as_deref().filter(|s| !s.is_empty()),
                cursor: q.cursor.as_deref().filter(|s| !s.is_empty()),
                limit: q.limit.unwrap_or(50),
            },
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to read audit_log",
            )
        })?
    };

    let data: Vec<Value> = page
        .items
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "actor_type": e.actor_type,
                "actor_id": e.actor_id,
                "action": e.action,
                "workspace_id": e.workspace_id,
                "target_type": e.target_type,
                "target_id": e.target_id,
                "ip": e.ip,
                "metadata": parse_and_redact_meta(&e.metadata_json),
                "created_at": e.created_at,
            })
        })
        .collect();

    Ok(Json(json!({
        "data": data,
        "meta": { "next_cursor": page.next_cursor },
    }))
    .into_response())
}

// ---------------------------------------------------------------- T-4.12 Live SSE stream

#[derive(Deserialize, Default)]
pub struct EventsQuery {
    /// When `true`, send a single burst snapshot (`status` + `metric` + `queue`)
    /// then close the stream (useful for testing & polling fallback).
    #[serde(default)]
    pub once: bool,
    /// Optional workspace filter for durable catch-up replay (`R5`).
    pub workspace_id: Option<String>,
    /// Optional Unix timestamp (ms) lower bound for catch-up replay (`R5`).
    pub since_ts: Option<i64>,
    /// Optional last seen governance event ID cursor for catch-up replay (`R5`).
    pub last_seen_id: Option<String>,
}

const LIVE_SSE_TICK_INTERVAL: Duration = Duration::from_secs(2);

/// Extract a durable `audit_log.id` cursor strictly for governance live SSE push frames so
/// reconnects via `Last-Event-ID` never anchor on non-governance events (`R5`).
fn extract_governance_sse_id(ev_name: &str, data: &str) -> Option<String> {
    if !matches!(
        ev_name,
        "claim.rejected"
            | "ticket.emergency"
            | "ticket.parity_review_requested"
            | "dispute.opened"
            | "dispute.resolved"
            | "dispute.escalated"
    ) {
        return None;
    }
    serde_json::from_str::<Value>(data).ok().and_then(|v| {
        v.get("event_id")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}
const LIVE_WORKSPACES_CACHE_TTL_MS: i64 = 2_000;

fn live_workspace_summaries(
    state: &SharedState,
    now: i64,
    bypass_cache: bool,
) -> Vec<workspaces::WorkspaceStatusSummary> {
    if !bypass_cache {
        let cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
        if let Some((fetched_at, ref items)) = *cache
            && now.saturating_sub(fetched_at) < LIVE_WORKSPACES_CACHE_TTL_MS
        {
            return items.clone();
        }
    }
    let fresh = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::list_status_summaries(conn.conn())
    };
    let mut cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
    match fresh {
        Ok(items) => {
            *cache = Some((now, items.clone()));
            items
        }
        Err(e) => {
            state.control.logger.warn(
                "failed to refresh live workspace summaries; keeping cached snapshot",
                &[crate::logging::field("error", &e.to_string())],
            );
            cache
                .as_ref()
                .map(|(_, items)| items.clone())
                .unwrap_or_default()
        }
    }
}

fn build_live_snapshot(state: &SharedState, bypass_cache: bool) -> (Value, String) {
    let now = now_ms();
    let workspaces_summary: Vec<Value> = live_workspace_summaries(state, now, bypass_cache)
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "slug": w.slug,
                "status": w.status,
                "actual_port": w.actual_port,
            })
        })
        .collect();
    let metrics = state.runtime.metrics.snapshot(state.runtime.queue_depth());
    let fingerprint = json!({
        "workspaces": &workspaces_summary,
        "metrics": &metrics,
    })
    .to_string();
    let snapshot = json!({
        "ts_ms": now,
        "uptime_ms": now.saturating_sub(state.control.started_at_ms),
        "workspaces": workspaces_summary,
        "metrics": metrics,
    });
    (snapshot, fingerprint)
}

struct LiveEventsStream {
    state: SharedState,
    once: bool,
    sent_initial: bool,
    event_rx_closed: bool,
    last_fingerprint: Option<String>,
    catchup_events: std::collections::VecDeque<mcp_studio_storage::disputes::GovernanceEvent>,
    event_rx: tokio::sync::mpsc::Receiver<(String, String)>,
    interval: Pin<Box<tokio::time::Interval>>,
}

impl Stream for LiveEventsStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.state.control.is_shutting_down() {
            return Poll::Ready(None);
        }
        if !self.sent_initial {
            self.sent_initial = true;
            let (snap, fingerprint) = build_live_snapshot(&self.state, true);
            self.last_fingerprint = Some(fingerprint);
            let ev = Event::default().event("status").data(snap.to_string());
            return Poll::Ready(Some(Ok(ev)));
        }
        if let Some(cev) = self.catchup_events.pop_front() {
            let payload = crate::disputes_api::governance_event_json(&cev).to_string();
            let ev = Event::default().id(cev.id).event(cev.event).data(payload);
            return Poll::Ready(Some(Ok(ev)));
        }
        if self.once {
            return Poll::Ready(None);
        }
        if !self.event_rx_closed {
            match self.event_rx.poll_recv(cx) {
                Poll::Ready(Some((ev_name, data))) => {
                    let mut ev = Event::default().event(ev_name.clone()).data(data.clone());
                    if let Some(ev_id) = extract_governance_sse_id(&ev_name, &data) {
                        ev = ev.id(ev_id);
                    }
                    return Poll::Ready(Some(Ok(ev)));
                }
                Poll::Ready(None) => {
                    self.event_rx_closed = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => {}
            }
        }
        loop {
            if self.state.control.is_shutting_down() {
                return Poll::Ready(None);
            }
            match self.interval.as_mut().poll_tick(cx) {
                Poll::Ready(_) => {
                    let (snap, fingerprint) = build_live_snapshot(&self.state, false);
                    if self.last_fingerprint.as_deref() == Some(fingerprint.as_str()) {
                        continue;
                    }
                    self.last_fingerprint = Some(fingerprint);
                    let ev = Event::default().event("metric").data(snap.to_string());
                    return Poll::Ready(Some(Ok(ev)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// `GET /api/v1/events` — SSE live dashboard (event-driven push + deduplicated 2s metric ticks).
pub async fn live_events(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let cursor_id = q
        .last_seen_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        });
    let ws_filter = q
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let catchup_events = if q.since_ts.is_some() || cursor_id.is_some() {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::disputes::list_governance_events(
            conn.conn(),
            ws_filter,
            q.since_ts,
            cursor_id.as_deref(),
            200,
        )
        .map_err(|e| {
            state.control.logger.error(
                "failed to load governance catch-up events for SSE",
                &[crate::logging::field("error", &e.to_string())],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to load governance catch-up events",
            )
        })?
        .into_iter()
        .collect()
    } else {
        std::collections::VecDeque::new()
    };

    let event_rx = state.control.subscribe_events();
    let start = tokio::time::Instant::now() + LIVE_SSE_TICK_INTERVAL;
    let mut interval = tokio::time::interval_at(start, LIVE_SSE_TICK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let stream = LiveEventsStream {
        state,
        once: q.once,
        sent_initial: false,
        event_rx_closed: false,
        last_fingerprint: None,
        catchup_events,
        event_rx,
        interval: Box::pin(interval),
    };

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("heartbeat"),
    ))
}

// ---------------------------------------------------------------- T-4.13 Headless TUI snapshot

/// Terminal summary for headless/SSH mode (`mcp-studio --status`).
pub fn render_tui_snapshot(db: &mcp_studio_storage::db::Db, now: i64) -> String {
    let c = db.conn();
    let mut warnings = Vec::new();
    let ws_list = match workspaces::list(c) {
        Ok(items) => items,
        Err(e) => {
            warnings.push(format!("workspaces query failed: {e}"));
            Vec::new()
        }
    };
    let rt_by_id: std::collections::HashMap<String, workspaces::WorkspaceStatusSummary> =
        match workspaces::list_status_summaries(c) {
            Ok(items) => items.into_iter().map(|s| (s.id.clone(), s)).collect(),
            Err(e) => {
                warnings.push(format!("workspace status summaries query failed: {e}"));
                std::collections::HashMap::new()
            }
        };
    let ops = match operations::list(c, None, 5) {
        Ok(items) => items,
        Err(e) => {
            warnings.push(format!("operations query failed: {e}"));
            Vec::new()
        }
    };
    let audit = match accounts::list_audit(
        c,
        &AuditFilter {
            limit: 5,
            ..Default::default()
        },
    ) {
        Ok(p) => p.items,
        Err(e) => {
            warnings.push(format!("audit query failed: {e}"));
            Vec::new()
        }
    };

    let mut out = String::new();
    out.push_str("=== MCP Studio Status (Headless TUI) ===\n");
    out.push_str(&format!(
        "Timestamp : {}\n",
        crate::logging::iso_timestamp(now)
    ));
    out.push_str(&format!("Workspaces: {}\n\n", ws_list.len()));

    out.push_str("SLUG                 STATUS     AUTH     PREF   ACTUAL  TITLE\n");
    out.push_str("--------------------------------------------------------------------\n");
    for w in &ws_list {
        let summary = rt_by_id.get(&w.id);
        let st = summary.map(|r| r.status.as_str()).unwrap_or("stopped");
        let pref = w
            .preferred_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "auto".into());
        let act = summary
            .and_then(|r| r.actual_port)
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{:<20} {:<10} {:<8} {:<6} {:<7} {}\n",
            w.slug, st, w.auth_mode, pref, act, w.title
        ));
    }

    if !ops.is_empty() {
        out.push_str("\nRecent Operations:\n");
        for o in &ops {
            out.push_str(&format!(
                "  {}  {:<18} {:<10} ws={}\n",
                o.id,
                o.kind,
                o.state,
                o.workspace_id.as_deref().unwrap_or("-")
            ));
        }
    }

    if !audit.is_empty() {
        out.push_str("\nRecent Audit:\n");
        for a in &audit {
            out.push_str(&format!(
                "  {}  {:<24} actor={}:{}\n",
                crate::logging::iso_timestamp(a.created_at),
                a.action,
                a.actor_type,
                a.actor_id.as_deref().unwrap_or("-")
            ));
        }
    }

    if !warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &warnings {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    out
}
