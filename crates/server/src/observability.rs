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
        (
            rt,
            total_db,
            failed_db,
            frozen,
            unfinished,
            sessions_n,
            quotas,
            token_analytics,
        )
    };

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
        if let Some(ref sec) = body.secret
            && !sec.is_empty()
        {
            let kv = mcp_studio_storage::secrets::current_key_version(db.conn()).unwrap_or(1);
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
            } else {
                let kv = mcp_studio_storage::secrets::current_key_version(db.conn()).unwrap_or(1);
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
        "claim.rejected" | "dispute.opened" | "dispute.resolved" | "dispute.escalated"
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

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::Config;
    use crate::control;
    use crate::http::{self, SharedState};
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    const CP_HOST: &str = "127.0.0.1:8787";

    fn setup_state() -> (std::path::PathBuf, SharedState, String, String) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f4d-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        rt.start_queue();
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(Level::Info));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        let h = accounts::hash_password("strong-pass-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = accounts::new_token();
            let c = accounts::new_token();
            let th = accounts::token_hash(&t);
            let ch = accounts::token_hash(&c);
            accounts::insert_session(
                db.conn(),
                &accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        (dir, state, format!("mcp_studio_session={tok}"), csrf)
    }

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn secret_redaction_in_audit_and_ring_log() {
        let mut v = json!({
            "user": "admin",
            "password": "plain-password",
            "nested": {
                "client_secret": "s3cr3t",
                "authorization": "Bearer xyz",
                "safe": "ok"
            }
        });
        redact_json_value(&mut v);
        assert_eq!(v["user"], "admin");
        assert_eq!(v["password"], "[REDACTED]");
        assert_eq!(v["nested"]["client_secret"], "[REDACTED]");
        assert_eq!(v["nested"]["authorization"], "[REDACTED]");
        assert_eq!(v["nested"]["safe"], "ok");

        let logger = Logger::new(Level::Info);
        logger.info(
            "test log",
            &[
                crate::logging::field("workspace", "dev"),
                crate::logging::field("setup_token", "secret-123"),
            ],
        );
        let logs = logger.recent(Some(Level::Info), 5);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].fields[0], ("workspace".into(), "dev".into()));
        assert_eq!(
            logs[0].fields[1],
            ("setup_token".into(), "[REDACTED]".into())
        );
    }

    #[tokio::test]
    async fn f4d_metrics_queue_tools_logs_audit_sse_cancel_and_tui() {
        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;

        // Run one tool call so metrics + queue get populated
        let obs_sid = "66666666-1111-4222-8333-444444444444";
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                ws_id,
                obs_sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-obs"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                db.conn(),
                ws_id,
                obs_sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let _ = state
            .runtime
            .call_in_workspace_with_session(
                ws_id,
                "agent-obs",
                Some(obs_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Monitor Metrics",
                        "knowledge_refs": [".knowledges/plan.md"]
                    }
                }),
            )
            .await
            .unwrap();

        // Insert 2 audit entries (one carries a secret field to test redaction) + 1 queued operation
        let queued_op_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            accounts::insert_audit(
                db.conn(),
                "user",
                Some("1"),
                "test.action_a",
                Some("workspace"),
                Some(ws_id),
                Some("127.0.0.1"),
                r#"{"token":"mcs_secret_raw","note":"safe"}"#,
                1000,
            )
            .unwrap();
            accounts::insert_audit(
                db.conn(),
                "user",
                Some("1"),
                "test.action_b",
                Some("workspace"),
                Some(ws_id),
                Some("127.0.0.1"),
                r#"{"ok":true}"#,
                2000,
            )
            .unwrap();
            operations::enqueue(db.conn(), Some(ws_id), "workspace.reload", 3000)
                .unwrap()
                .id
        };

        state.control.logger.set_logs_dir(dir.join("logs"));
        state.control.logger.warn(
            "test warning",
            &[
                crate::logging::field("workspace_id", ws_id),
                crate::logging::field("api_key", "super-secret"),
            ],
        );
        state.control.logger.warn(
            "other workspace warning",
            &[crate::logging::field("workspace_id", "ws-other-isolated")],
        );

        let app = control::router(state.clone());

        // 1. GET metrics
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/metrics"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let m = read_json(res).await;
        assert_eq!(m["data"]["tools"]["total"], 1);
        assert_eq!(m["data"]["tools"]["succeeded"], 1);
        assert_eq!(m["data"]["queue"]["persisted_total"], 1);

        // 2. GET queue & tools & logs
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/queue"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            read_json(res).await["data"]["recent"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tools"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(!read_json(res).await["data"].as_array().unwrap().is_empty());

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/logs?level=warn&limit=10"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let logs_json = read_json(res).await;
        let logs_str = logs_json.to_string();
        assert!(!logs_str.contains("super-secret"));
        assert!(logs_str.contains("[REDACTED]"));
        assert!(logs_str.contains("test warning"));
        assert!(!logs_str.contains("other workspace warning"));
        let ws_log_file = dir.join("logs").join(format!("{ws_id}.jsonl"));
        let persisted = std::fs::read_to_string(&ws_log_file).unwrap();
        assert!(persisted.contains("test warning"));
        assert!(persisted.contains("[REDACTED]"));
        assert!(!persisted.contains("super-secret"));
        assert!(!persisted.contains("other workspace warning"));

        // 3. GET audit with cursor pagination + secret redaction
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/audit?limit=1")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let page1 = read_json(res).await;
        assert_eq!(page1["data"].as_array().unwrap().len(), 1);
        let cursor = page1["meta"]["next_cursor"].as_str().unwrap().to_string();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/audit?limit=10&cursor={cursor}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let page2 = read_json(res).await;
        assert!(!page2.to_string().contains("mcs_secret_raw"));
        assert!(page2.to_string().contains("[REDACTED]"));

        // 4. DELETE /api/v1/operations/{id} cancels the queued operation
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/operations/{queued_op_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_json(res).await["data"]["state"], "cancelled");

        // 5. GET /api/v1/events?once=true returns an SSE text/event-stream
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/events?once=true")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/event-stream"));
        let sse_body =
            String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
        assert!(sse_body.contains("event: status"));
        assert!(sse_body.contains("\"tools_total\":1"));

        // 6. Headless TUI snapshot
        let tui = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            render_tui_snapshot(&db, 5000)
        };
        assert!(tui.contains("MCP Studio Status"));
        assert!(tui.contains("dev"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f18_quotas_rate_limit_429_and_agent_token_analytics() {
        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // 1. Default quotas GET returns all zeros (unlimited)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/quotas"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let q0 = read_json(res).await;
        assert_eq!(q0["data"]["quotas"]["max_tool_calls_per_minute"], 0);

        // 2. Configure strict workspace quota: max 2 tool calls/min + token cost rates
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/quotas"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "max_tool_calls_per_minute": 2,
                            "max_execution_ms_per_hour": 0,
                            "max_buffer_bytes": 0,
                            "max_index_symbols": 0,
                            "max_daily_tokens": 100000,
                            "cost_per_1k_input_micros": 3000,
                            "cost_per_1k_output_micros": 15000
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 3. Execute 2 MCP tools/call requests (allowed), 3rd hits 429 quota_exceeded + Retry-After
        let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
        let sess_id = "11111111-1111-4111-8111-111111111111";
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                ws_id,
                sess_id,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-alpha"),
                crate::mcp::PROTOCOL_VERSION,
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                crate::control::now_ms(),
            )
            .unwrap();
        }
        let make_call = |id: u64| {
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-agent-id", "agent-alpha")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/call",
                        "params": {
                            "name": "ticket.list",
                            "arguments": { "session_id": sess_id }
                        }
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let r1 = mcp_app.clone().oneshot(make_call(1)).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = mcp_app.clone().oneshot(make_call(2)).await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        let r3 = mcp_app.clone().oneshot(make_call(3)).await.unwrap();
        assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r3.headers().contains_key("retry-after"));
        let err3 = read_json(r3).await;
        assert_eq!(err3["error"]["data"]["code"], "quota_exceeded");
        assert_eq!(err3["error"]["data"]["resource"], "tool_calls_per_minute");

        // 4. GET /api/v1/workspaces/{id}/metrics reports quota_exceeded=1 and agent/session token analytics
        let mres = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/metrics"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mres.status(), StatusCode::OK);
        let mj = read_json(mres).await;
        assert_eq!(mj["data"]["failures"]["quota_exceeded"], 1);
        assert_eq!(mj["data"]["quotas"]["max_tool_calls_per_minute"], 2);
        assert_eq!(mj["data"]["token_analytics"]["totals"]["tool_calls"], 2);
        assert!(
            mj["data"]["token_analytics"]["totals"]["total_tokens"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        assert!(
            mj["data"]["token_analytics"]["totals"]["estimated_cost_micros"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        let by_agent = mj["data"]["token_analytics"]["by_agent"]
            .as_array()
            .unwrap();
        assert_eq!(by_agent.len(), 1);
        assert_eq!(by_agent[0]["agent_id"], "agent-alpha");
        assert_eq!(by_agent[0]["tool_calls"], 2);

        let by_session = mj["data"]["token_analytics"]["by_session"]
            .as_array()
            .unwrap();
        assert_eq!(by_session.len(), 1);
        assert_eq!(by_session[0]["session_key"], sess_id);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f18_prometheus_metrics_and_hmac_webhook_crud_retry_ssrf() {
        use std::io::{Read, Write};
        use std::net::Ipv4Addr;

        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // 1. Scrape GET /api/v1/metrics/prometheus
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/metrics/prometheus")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/plain; version=0.0.4"), "{ct}");
        let prom_text =
            String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
        assert!(prom_text.contains("mcp_studio_workspaces_total 1"));
        assert!(prom_text.contains("mcp_studio_workspace_tool_calls_total{workspace=\"dev\"}"));
        assert!(prom_text.contains("mcp_studio_workspace_quota_exceeded_total{workspace=\"dev\"}"));
        assert!(prom_text.contains("mcp_studio_workspace_tokens_total{workspace=\"dev\"}"));

        // 2. Under default SSRF policy, creating a loopback/metadata webhook is blocked (422 unsafe_webhook_url)
        let loopback_url = format!("http://{}:9999/hook", Ipv4Addr::LOCALHOST);
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/webhooks")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "workspace_id": ws_id,
                            "url": loopback_url,
                            "events": ["quota.exceeded"],
                            "secret": "wh-secret-top-99"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(read_json(bad).await["error"]["code"], "unsafe_webhook_url");

        // 3. Enable private dev SSRF policy & spawn mock receiver (503 first, then 200)
        state.runtime.set_allow_private_dev(true);
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let _mock = std::thread::spawn(move || {
            for i in 0..2 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut data = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = sock.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_text = String::from_utf8_lossy(&data[..pos]);
                        let content_len: usize = hdr_text
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if data.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&data).into_owned());
                let resp = if i == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let hook_url = format!("http://{addr}/events");
        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/webhooks")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "workspace_id": ws_id,
                            "url": hook_url,
                            "events": ["quota.exceeded", "ticket.frozen"],
                            "secret": "wh-secret-top-99"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_j = read_json(created).await;
        let wh_id = created_j["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(created_j["data"]["has_secret"], true);
        assert!(!created_j.to_string().contains("wh-secret-top-99"));

        // 4. GET /api/v1/webhooks lists webhook without secret plaintext
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/webhooks?workspace_id={ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_j = read_json(list_res).await;
        assert_eq!(list_j["data"].as_array().unwrap().len(), 1);
        assert!(!list_j.to_string().contains("wh-secret-top-99"));

        // 5. POST /api/v1/webhooks/{id}/test succeeds on attempt 2 with valid HMAC-SHA256 signature
        let test_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/webhooks/{wh_id}/test"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(test_res.status(), StatusCode::OK);
        let test_j = read_json(test_res).await;
        assert_eq!(test_j["data"]["ok"], true);
        assert_eq!(test_j["data"]["http_status"], 200);
        assert_eq!(test_j["data"]["attempts"], 2);

        let raw_req = rx.recv().unwrap();
        let (_hdrs, body_part) = raw_req.split_once("\r\n\r\n").unwrap();
        let expected_sig = format!(
            "sha256={}",
            crate::outbound::hmac_sha256_hex(b"wh-secret-top-99", body_part.as_bytes())
        );
        assert!(
            raw_req.to_ascii_lowercase().contains(&format!(
                "x-mcp-studio-signature-256: {}",
                expected_sig.to_ascii_lowercase()
            )),
            "{raw_req}"
        );

        // 5b. Fail-closed: corrupting encrypted secret ciphertext blocks unsigned test delivery (500 secret_decrypt_failed)
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute(
                    "UPDATE secrets SET ciphertext = X'DEADBEEF' WHERE owner_type = 'webhook' AND owner_id = ?1",
                    rusqlite::params![&wh_id],
                )
                .unwrap();
        }
        let corrupt_test_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/webhooks/{wh_id}/test"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(corrupt_test_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            read_json(corrupt_test_res).await["error"]["code"],
            "secret_decrypt_failed"
        );

        // 6. DELETE /api/v1/webhooks/{id} removes webhook + encrypted secret atomically
        let del_res = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/webhooks/{wh_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud_p2_01_webhook_dispatcher_tracks_drains_and_rejects_after_shutdown() {
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        let dispatcher = WebhookDispatcher::new(2);
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        for idx in 0..3 {
            let done_c = done.clone();
            let accepted = dispatcher.spawn_tracked(&logger, &format!("wh-{idx}"), async move {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                done_c.fetch_add(1, Ordering::SeqCst);
            });
            assert!(accepted);
        }

        let report = dispatcher
            .drain(std::time::Duration::from_secs(2), &logger)
            .await;
        assert_eq!(report.completed, 3);
        assert_eq!(report.timed_out, 0);
        assert_eq!(report.failed, 0);
        assert_eq!(done.load(Ordering::SeqCst), 3);

        // New dispatches after shutdown must be rejected without spawning.
        let late = dispatcher.spawn_tracked(&logger, "wh-late", async {});
        assert!(!late);

        // Straggler exceeding drain timeout is aborted cleanly and counted.
        let dispatcher2 = WebhookDispatcher::new(1);
        assert!(dispatcher2.spawn_tracked(&logger, "wh-slow", async {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }));
        let report2 = dispatcher2
            .drain(std::time::Duration::from_millis(25), &logger)
            .await;
        assert_eq!(report2.completed, 0);
        assert_eq!(report2.timed_out, 1);
    }

    #[tokio::test]
    async fn live_sse_stream_deduplicates_unchanged_ticks_and_tracks_subscribers() {
        let (dir, state, _cookie, _csrf) = setup_state();
        assert!(!state.control.has_live_subscribers());

        let event_rx = state.control.subscribe_events();
        assert!(state.control.has_live_subscribers());

        let start = tokio::time::Instant::now() + Duration::from_millis(20);
        let mut interval = tokio::time::interval_at(start, Duration::from_millis(20));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut stream = LiveEventsStream {
            state: state.clone(),
            once: false,
            sent_initial: false,
            event_rx_closed: false,
            last_fingerprint: None,
            catchup_events: std::collections::VecDeque::new(),
            event_rx,
            interval: Box::pin(interval),
        };

        // 1. Initial poll returns the `status` snapshot immediately.
        let first = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await;
        assert!(first.is_some());
        assert!(stream.last_fingerprint.is_some());

        // 2. While state is unchanged, periodic ticks are skipped (no duplicate `metric` frames).
        let idle = tokio::time::timeout(
            Duration::from_millis(75),
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
        )
        .await;
        assert!(
            idle.is_err(),
            "unchanged periodic ticks must be deduplicated"
        );

        // 3. Once metrics change, the next periodic tick emits a `metric` frame.
        state
            .runtime
            .metrics
            .tools_total
            .fetch_add(1, Ordering::Relaxed);
        let changed = tokio::time::timeout(
            Duration::from_millis(120),
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
        )
        .await;
        assert!(changed.is_ok(), "metric change must emit a new SSE frame");

        // 4. Dropping the stream closes its receiver and updates has_live_subscribers().
        drop(stream);
        assert!(!state.control.has_live_subscribers());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn live_sse_attaches_event_id_only_for_governance_events_with_cursor() {
        let (dir, state, _cookie, _csrf) = setup_state();
        let event_rx = state.control.subscribe_events();
        let start = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut interval = tokio::time::interval_at(start, Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let stream = LiveEventsStream {
            state: state.clone(),
            once: false,
            sent_initial: true,
            event_rx_closed: false,
            last_fingerprint: None,
            catchup_events: std::collections::VecDeque::new(),
            event_rx,
            interval: Box::pin(interval),
        };
        let mut body = Sse::new(stream).into_response().into_body();

        state.control.publish_event(
            "dispute.opened",
            json!({
                "event": "dispute.opened",
                "event_id": "a_live_cursor_1",
                "workspace_id": "ws-dev-0001"
            })
            .to_string(),
        );
        state.control.publish_event(
            "workspace.log",
            json!({
                "event_id": "a_should_not_attach",
                "workspace_id": "ws-dev-0001"
            })
            .to_string(),
        );
        state.control.publish_event(
            "ticket.updated",
            json!({
                "event": "dispute.resolved",
                "event_id": "a_should_not_attach_ticket",
                "workspace_id": "ws-dev-0001"
            })
            .to_string(),
        );
        state.control.publish_event(
            "claim.rejected",
            json!({
                "event": "claim.rejected",
                "event_id": "a_live_cursor_2",
                "workspace_id": "ws-dev-0001"
            })
            .to_string(),
        );

        let f1 = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let s1 = String::from_utf8(f1.into_data().unwrap().to_vec()).unwrap();
        assert!(
            s1.contains("event:dispute.opened") || s1.contains("event: dispute.opened"),
            "{s1}"
        );
        assert!(
            s1.contains("id:a_live_cursor_1") || s1.contains("id: a_live_cursor_1"),
            "{s1}"
        );

        let f2 = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let s2 = String::from_utf8(f2.into_data().unwrap().to_vec()).unwrap();
        assert!(s2.contains("workspace.log"), "{s2}");
        assert!(
            !s2.contains("id:"),
            "non-governance event must not attach id: {s2}"
        );

        let f3 = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let s3 = String::from_utf8(f3.into_data().unwrap().to_vec()).unwrap();
        assert!(s3.contains("ticket.updated"), "{s3}");
        assert!(
            !s3.contains("id:"),
            "ticket.updated must not attach id: {s3}"
        );

        let f4 = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let s4 = String::from_utf8(f4.into_data().unwrap().to_vec()).unwrap();
        assert!(s4.contains("claim.rejected"), "{s4}");
        assert!(
            s4.contains("id:a_live_cursor_2") || s4.contains("id: a_live_cursor_2"),
            "{s4}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud_t5_06_webhook_dispatcher_sheds_when_tracked_capacity_reached() {
        let dispatcher = WebhookDispatcher::new(2);
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        let (tx, rx) = tokio::sync::watch::channel(false);

        for i in 0..MAX_TRACKED_WEBHOOK_TASKS {
            let mut r = rx.clone();
            assert!(
                dispatcher.spawn_tracked(&logger, "test.cap", async move {
                    let _ = r.wait_for(|done| *done).await;
                }),
                "task {i} below cap must be accepted"
            );
        }

        // At capacity: additional dispatch must be shed cleanly (returns false).
        assert!(
            !dispatcher.spawn_tracked(&logger, "test.overflow", async {}),
            "dispatch above MAX_TRACKED_WEBHOOK_TASKS must be shed"
        );

        let _ = tx.send(true);
        let report = dispatcher.drain(Duration::from_secs(2), &logger).await;
        assert_eq!(report.timed_out, 0);
        assert_eq!(report.failed, 0);
        assert_eq!(report.completed, MAX_TRACKED_WEBHOOK_TASKS);
    }

    #[tokio::test]
    async fn t29_5_end_to_end_pressure_cycle_prometheus_and_healthz() {
        use mcp_studio_core::resources::{
            ClaimPriority, DEFAULT_MIN_RAM_FLOOR_BYTES, HostMetricsSnapshot, PressureLevel,
        };

        const MIB: u64 = 1024 * 1024;
        let (dir, state, cookie, _csrf) = setup_state();
        let app = control::router(state.clone());

        let healthy = HostMetricsSnapshot {
            mem_total_bytes: 16_000 * MIB,
            mem_available_bytes: 8_000 * MIB,
            self_rss_bytes: 40 * MIB,
            cgroup_limit_bytes: Some(256 * MIB),
            psi_mem_some10: Some(0.0),
            psi_mem_full10: Some(0.0),
            psi_cpu_some10: Some(0.0),
            cpu_cores: 8,
        };
        let mut t = 10_000i64;
        // L0 Normal
        let o0 = state.runtime.governor.update_host_metrics(healthy, t);
        assert_eq!(o0.current_level, PressureLevel::Normal);
        assert_eq!(o0.snapshot.soft_ceiling_bytes, (256 * MIB * 75) / 100);
        assert_eq!(o0.snapshot.hard_ceiling_bytes, (256 * MIB * 80) / 100);
        assert_eq!(o0.snapshot.floor_bytes, DEFAULT_MIN_RAM_FLOOR_BYTES);

        // L0 -> L1 Tight (2 ticks)
        let mut tight = healthy;
        tight.psi_mem_some10 = Some(8.0);
        t += 2_000;
        state.runtime.governor.update_host_metrics(tight, t);
        t += 2_000;
        let o1 = state.runtime.governor.update_host_metrics(tight, t);
        assert_eq!(o1.current_level, PressureLevel::Tight);

        // L1 -> L2 Contention (2 ticks)
        let mut contention = healthy;
        contention.psi_mem_some10 = Some(25.0);
        t += 2_000;
        state.runtime.governor.update_host_metrics(contention, t);
        t += 2_000;
        let o2 = state.runtime.governor.update_host_metrics(contention, t);
        assert_eq!(o2.current_level, PressureLevel::Contention);

        // L2 -> L3 Critical (1 tick immediate)
        let mut critical = healthy;
        critical.psi_mem_full10 = Some(20.0);
        t += 2_000;
        let o3 = state.runtime.governor.update_host_metrics(critical, t);
        assert_eq!(o3.current_level, PressureLevel::Critical);
        assert_eq!(o3.snapshot.floor_bytes, DEFAULT_MIN_RAM_FLOOR_BYTES);
        assert_eq!(
            o3.snapshot.effective_budget_bytes,
            DEFAULT_MIN_RAM_FLOOR_BYTES
        );
        assert_eq!(state.runtime.effective_worker_limit(), 2);

        // Trigger one reclaim event & one background shed rejection so counters > 0.
        let _freed = state.runtime.reclaim_for_pressure(0, t);
        state.runtime.governor.budget().record_reclaim_event();
        assert!(
            state
                .runtime
                .claim_memory(4096, ClaimPriority::Background)
                .await
                .is_err()
        );

        // Verify /api/v1/metrics/prometheus exposes all resource governor metrics cleanly.
        let prom_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/metrics/prometheus")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prom_res.status(), StatusCode::OK);
        let prom_body = String::from_utf8(
            prom_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for expected in [
            "mcp_studio_resource_pressure_level 3",
            "mcp_studio_memory_rss_bytes ",
            "mcp_studio_memory_soft_ceiling_bytes ",
            "mcp_studio_memory_hard_ceiling_bytes ",
            "mcp_studio_memory_floor_bytes 33554432",
            "mcp_studio_memory_budget_effective_bytes 33554432",
            "mcp_studio_memory_claimed_bytes 0",
            "mcp_studio_worker_concurrency_effective 2",
            "mcp_studio_memory_reclaim_events_total 1",
            "mcp_studio_memory_claim_retries_total ",
            "mcp_studio_memory_claim_rejected_total 1",
        ] {
            assert!(
                prom_body.contains(expected),
                "missing Prometheus metric '{expected}' in:\n{prom_body}"
            );
        }

        // Verify /healthz includes the resources summary object.
        let hz_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz_res.status(), StatusCode::OK);
        let hz_json: Value =
            serde_json::from_slice(&hz_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(hz_json["resources"]["pressure_level"], "critical");
        assert_eq!(hz_json["resources"]["pressure_level_code"], 3);
        assert_eq!(
            hz_json["resources"]["floor_bytes"],
            DEFAULT_MIN_RAM_FLOOR_BYTES
        );
        assert_eq!(hz_json["resources"]["effective_workers"], 2);

        // Full 30s hysteresis recovery: Critical -> Contention -> Tight -> Normal.
        for expected_lvl in [
            PressureLevel::Contention,
            PressureLevel::Tight,
            PressureLevel::Normal,
        ] {
            t += 2_000;
            state.runtime.governor.update_host_metrics(healthy, t);
            t += 30_000;
            let rec = state.runtime.governor.update_host_metrics(healthy, t);
            assert_eq!(rec.current_level, expected_lvl);
        }

        std::fs::remove_dir_all(&dir).ok();
    }
}
