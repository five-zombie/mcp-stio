//! axum router: control plane (healthz + metrics) + MCP listener
//! (T-0.4/T-0.5/T-1.8). The control plane and data plane never share a port.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::VERSION;
use crate::auth::{self, AuthDenied, AuthResult};
use crate::config::Config;
use crate::mcp::{self, SESSION_HEADER};
use crate::tools::{self, ToolRuntime};
use mcp_studio_core::sessions::Sessions;

mod helpers;
mod mcp_post;
#[cfg(test)]
mod tests;
mod trace;

pub(crate) use helpers::resource_base;
use helpers::*;
use mcp_post::mcp_post_for;
pub(crate) use trace::redact_large_json_preview;
use trace::trace_mcp_http;

pub struct AppState {
    pub sessions: Sessions,
    pub max_body: usize,
    pub runtime: Arc<ToolRuntime>,
    pub control: crate::control::ControlState,
}

pub type SharedState = Arc<AppState>;

/// Default MCP header session idle TTL (20 minutes in milliseconds, D29 / T-9.9).
pub const DEFAULT_MCP_SESSION_IDLE_MS: i64 =
    mcp_studio_storage::mcp_sessions::HEADER_SESSION_IDLE_MS;

pub fn build_state(
    cfg: &Config,
    data_dir: &str,
    runtime: Arc<ToolRuntime>,
    setup_token: Option<&str>,
    logger: Arc<crate::logging::Logger>,
) -> SharedState {
    let started_at_ms = now_ms();
    let instance = crate::control::InstanceView::from_config(cfg, data_dir);
    let trusted_proxy_cidrs =
        mcp_studio_core::cors::parse_cidrs(&cfg.control_plane_trusted_proxy_cidrs)
            .unwrap_or_default();
    let state = Arc::new(AppState {
        sessions: Sessions::new(DEFAULT_MCP_SESSION_IDLE_MS),
        max_body: cfg.max_body_bytes,
        runtime,
        control: crate::control::ControlState::new(crate::control::ControlStateInit {
            instance,
            tls_mode: cfg.control_plane_tls_mode,
            started_at_ms,
            now: started_at_ms,
            setup_token,
            logger: logger.clone(),
            trusted_proxy_cidrs,
            cloudflared_bin: cfg.cloudflared_bin.clone(),
        }),
    });
    let weak_cmd = Arc::downgrade(&state);
    state
        .runtime
        .commands
        .set_status_hook(Arc::new(move |snap| {
            if let Some(st) = weak_cmd.upgrade() {
                st.runtime.on_command_snapshot_updated(snap);
                if st.control.has_live_subscribers() {
                    let payload = serde_json::json!({
                        "workspace_id": snap.workspace_id,
                        "alias": snap.alias,
                        "runtime": crate::commands_api::runtime_snapshot_json(snap, false),
                    });
                    st.control
                        .publish_event("workspace.command_updated", payload.to_string());
                }
            }
        }));
    let weak_reclaim = Arc::downgrade(&state);
    state
        .runtime
        .set_control_reclaim_hook(Arc::new(move |level, now, allow_shrink| {
            let Some(st) = weak_reclaim.upgrade() else {
                return 0;
            };
            let traces = st.control.request_traces.reclaim(level, allow_shrink) as u64;
            let proxy_cache = st.control.proxy.reclaim_cache(level, now, allow_shrink) as u64;
            let logs = st.control.logger.reclaim(level, allow_shrink) as u64;
            let live_ws = u64::from(st.control.reclaim_live_workspaces_cache(level, now));
            traces
                .saturating_mul(4_096)
                .saturating_add(proxy_cache.saturating_mul(2_048))
                .saturating_add(logs.saturating_mul(512))
                .saturating_add(live_ws.saturating_mul(1_024))
        }));
    let weak_cw = Arc::downgrade(&state);
    state
        .runtime
        .set_contract_event_hook(Arc::new(move |consumer_ws_id, payload| {
            let Some(st) = weak_cw.upgrade() else {
                return;
            };
            let payload_str = payload.to_string();
            st.control
                .publish_event("contract.upstream_changed", payload_str.clone());
            if let Some(tid) = payload.get("created_ticket_id").and_then(|v| v.as_str()) {
                let ticket_ev = serde_json::json!({
                    "workspace_id": consumer_ws_id,
                    "ticket_id": tid,
                    "state": "requested",
                    "urgency": "normal",
                    "source": "contract_watcher",
                })
                .to_string();
                st.control
                    .publish_event("ticket.requested", ticket_ev.clone());
                st.control.publish_event("ticket.updated", ticket_ev);
            }
            crate::observability::dispatch_webhooks_for_event(
                &st,
                Some(consumer_ws_id),
                "contract.upstream_changed",
                payload_str,
            );
        }));
    let weak_ctrl_ev = Arc::downgrade(&state);
    state
        .runtime
        .set_control_event_hook(Arc::new(move |event, payload| {
            if let Some(st) = weak_ctrl_ev.upgrade() {
                st.control.publish_event(event, payload.to_string());
            }
        }));
    let weak = Arc::downgrade(&state);
    logger.set_workspace_log_hook(Arc::new(move |ws_id, entry| {
        if let Some(st) = weak.upgrade()
            && st.control.has_live_subscribers()
        {
            let fields: serde_json::Map<String, serde_json::Value> = entry
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                .collect();
            let payload = serde_json::json!({
                "workspace_id": ws_id,
                "entry": {
                    "ts": entry.ts,
                    "ts_ms": entry.ts_ms,
                    "level": entry.level.label(),
                    "msg": entry.msg,
                    "fields": fields,
                }
            });
            st.control
                .publish_event("workspace.log", payload.to_string());
        }
    }));
    state
}

/// Production MCP listener router for a single workspace with live HTTP request/response
/// capture (max 20 newest entries per workspace; older entries evicted automatically).
pub fn mcp_app_for_workspace(workspace_id: String, state: SharedState) -> Router {
    let ws_for_trace = workspace_id.clone();
    mcp_router_for_workspace(workspace_id, state.max_body)
        .layer(axum::middleware::from_fn_with_state(
            (state.clone(), ws_for_trace),
            trace_mcp_http,
        ))
        .with_state(state)
}

/// Test helper: MCP router bound to the dev fixture workspace (production always uses `mcp_app_for_workspace`).
#[cfg(test)]
pub fn mcp_router(max_body: usize) -> Router<SharedState> {
    mcp_router_for_workspace(auth::default_workspace().to_string(), max_body)
}

fn log_mcp_route(
    state: &AppState,
    workspace_id: &str,
    method: &str,
    path: &str,
    status: StatusCode,
    detail: &str,
) {
    let code = status.as_u16();
    let level = if code >= 500 {
        crate::config::Level::Error
    } else if code >= 400 {
        crate::config::Level::Warn
    } else if path.starts_with("/.well-known/") {
        crate::config::Level::Debug
    } else {
        crate::config::Level::Info
    };
    state.control.logger.log(
        level,
        "mcp listener request",
        &[
            crate::logging::field("workspace_id", workspace_id),
            crate::logging::field("method", method),
            crate::logging::field("path", path),
            crate::logging::int_field("status", i64::from(code)),
            crate::logging::field("detail", detail),
        ],
    );
}

fn mcp_method_not_allowed_empty() -> Response {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header("allow", "POST, OPTIONS")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::METHOD_NOT_ALLOWED.into_response())
}

/// MCP listener bound to a single `workspace_id` (F4b: T-4.4, T-4.5; F5: T-5.6–T-5.7; F7: T-7.1).
pub fn mcp_router_for_workspace(workspace_id: String, max_body: usize) -> Router<SharedState> {
    let ws_post = workspace_id.clone();
    let ws_opt = workspace_id.clone();
    let ws_get_mcp = workspace_id.clone();
    let ws_del_mcp = workspace_id.clone();
    let ws_meta = workspace_id.clone();
    let ws_meta_mcp = workspace_id.clone();
    let ws_as_meta = workspace_id.clone();
    let ws_as_meta_mcp = workspace_id.clone();
    let ws_oidc_meta = workspace_id.clone();
    let ws_oidc_meta_mcp = workspace_id.clone();
    let ws_jwks = workspace_id.clone();
    let ws_register = workspace_id.clone();
    let ws_register_opt = workspace_id.clone();
    let ws_auth_get = workspace_id.clone();
    let ws_token = workspace_id.clone();
    let ws_token_opt = workspace_id.clone();
    let ws_revoke = workspace_id.clone();
    let ws_revoke_opt = workspace_id.clone();
    let ws_root = workspace_id.clone();
    let ws_health = workspace_id.clone();
    let ws_healthz = workspace_id.clone();
    let ws_fallback = workspace_id;
    Router::new()
        .route(
            "/",
            get(move |state, headers| {
                let ws = ws_root.clone();
                async move { workspace_health_for(state, ws, headers).await }
            }),
        )
        .route(
            "/health",
            get(move |state, headers| {
                let ws = ws_health.clone();
                async move { workspace_health_for(state, ws, headers).await }
            }),
        )
        .route(
            "/healthz",
            get(move |state, headers| {
                let ws = ws_healthz.clone();
                async move { workspace_health_for(state, ws, headers).await }
            }),
        )
        .route(
            "/mcp",
            post(move |state, headers, body| {
                let ws = ws_post.clone();
                async move { mcp_post_for(state, ws, headers, body).await }
            })
            .options(move |state, headers| {
                let ws = ws_opt.clone();
                async move { mcp_options_for(state, ws, headers).await }
            })
            .get(
                move |State(state): State<SharedState>, headers: HeaderMap| {
                    let ws = ws_get_mcp.clone();
                    async move {
                        let accept = mcp_post::header_str_for_log(&headers, "accept");
                        let has_auth = headers.contains_key("authorization");
                        let resp = mcp_method_not_allowed_empty();
                        log_mcp_route(
                            &state,
                            &ws,
                            "GET",
                            "/mcp",
                            resp.status(),
                            &format!("accept={accept} has_auth={has_auth}"),
                        );
                        resp
                    }
                },
            )
            .delete(move |State(state): State<SharedState>| {
                let ws = ws_del_mcp.clone();
                async move {
                    let resp = mcp_method_not_allowed_empty();
                    log_mcp_route(&state, &ws, "DELETE", "/mcp", resp.status(), "");
                    resp
                }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            oauth_get_route(
                ws_meta,
                "/.well-known/oauth-protected-resource",
                protected_resource_for,
            ),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            oauth_get_route(
                ws_meta_mcp,
                "/.well-known/oauth-protected-resource/mcp",
                protected_resource_for,
            ),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            oauth_get_route(
                ws_as_meta,
                "/.well-known/oauth-authorization-server",
                crate::oauth_provider::authorization_server_metadata,
            ),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            oauth_get_route(
                ws_as_meta_mcp,
                "/.well-known/oauth-authorization-server/mcp",
                crate::oauth_provider::authorization_server_metadata,
            ),
        )
        .route(
            "/.well-known/openid-configuration",
            oauth_get_route(
                ws_oidc_meta,
                "/.well-known/openid-configuration",
                crate::oauth_provider::authorization_server_metadata,
            ),
        )
        .route(
            "/.well-known/openid-configuration/mcp",
            oauth_get_route(
                ws_oidc_meta_mcp,
                "/.well-known/openid-configuration/mcp",
                crate::oauth_provider::authorization_server_metadata,
            ),
        )
        .route(
            "/.well-known/jwks.json",
            oauth_get_route(
                ws_jwks,
                "/.well-known/jwks.json",
                crate::oauth_provider::jwks_endpoint,
            ),
        )
        .route(
            "/oauth/register",
            post(move |state: State<SharedState>, headers: HeaderMap, body| {
                let ws = ws_register.clone();
                async move {
                    with_oauth_cors(state, ws, headers, "POST", "/oauth/register", |s, w| {
                        crate::oauth_provider::register_client(s, w, body)
                    })
                    .await
                }
            })
            .options(move |state: State<SharedState>, headers: HeaderMap| {
                let ws = ws_register_opt.clone();
                async move { oauth_options_for(state, ws, headers, "/oauth/register").await }
            }),
        )
        .route(
            "/oauth/authorize",
            get(move |state: State<SharedState>, query| {
                let ws = ws_auth_get.clone();
                async move {
                    let st = state.0.clone();
                    let resp = crate::oauth_provider::authorize_get(state, ws.clone(), query).await;
                    log_mcp_route(&st, &ws, "GET", "/oauth/authorize", resp.status(), "");
                    resp
                }
            }),
        )
        .route(
            "/oauth/token",
            post(move |state: State<SharedState>, headers: HeaderMap, body| {
                let ws = ws_token.clone();
                async move {
                    let h2 = headers.clone();
                    with_oauth_cors(state, ws, headers, "POST", "/oauth/token", move |s, w| {
                        crate::oauth_provider::token_endpoint(s, w, h2, body)
                    })
                    .await
                }
            })
            .options(move |state: State<SharedState>, headers: HeaderMap| {
                let ws = ws_token_opt.clone();
                async move { oauth_options_for(state, ws, headers, "/oauth/token").await }
            }),
        )
        .route(
            "/oauth/revoke",
            post(move |state: State<SharedState>, headers: HeaderMap, body| {
                let ws = ws_revoke.clone();
                async move {
                    with_oauth_cors(state, ws, headers, "POST", "/oauth/revoke", |s, w| {
                        crate::oauth_provider::revoke_endpoint(s, w, body)
                    })
                    .await
                }
            })
            .options(move |state: State<SharedState>, headers: HeaderMap| {
                let ws = ws_revoke_opt.clone();
                async move { oauth_options_for(state, ws, headers, "/oauth/revoke").await }
            }),
        )
        // Hard transport cap at max_body + 1 so Axum rejects multi-MiB floods early while
        // still letting requests just over max_body return the JSON-RPC 413 envelope + CORS.
        .layer(axum::extract::DefaultBodyLimit::max(
            max_body.saturating_add(1),
        ))
        .fallback(move |state: State<SharedState>, request: Request| {
            let ws = ws_fallback.clone();
            async move { mcp_fallback(state, ws, request).await }
        })
}

/// Public identity & health of the workspace listener (`/` / `/health` / `/healthz`, F7: T-7.1).
/// Never contains a token/secret; omits internal local filesystem paths & bind ports on public requests.
async fn workspace_health_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
) -> Response {
    let is_public = auth::is_public_request(&headers);
    let st_bg = state.clone();
    let ws_bg = workspace_id.clone();
    let lookup: Result<_, (&'static str, String)> = tokio::task::spawn_blocking(move || {
        st_bg.runtime.with_reader(|db| {
            mcp_studio_storage::workspaces::get(db.conn(), &ws_bg)
                .map_err(|err| ("failed to load workspace for health check", err.to_string()))
                .and_then(|ws| {
                    mcp_studio_storage::workspaces::get_runtime(db.conn(), &ws_bg)
                        .map(|rt| (ws, rt))
                        .map_err(|err| {
                            (
                                "failed to load workspace runtime for health check",
                                err.to_string(),
                            )
                        })
                })
        })
    })
    .await
    .unwrap_or_else(|e| Err(("workspace health lookup task failed", e.to_string())));
    let (ws, rt) = match lookup {
        Ok(pair) => pair,
        Err((msg, err)) => {
            let detail = record_http_db_error(&state, msg, &workspace_id, err);
            log_mcp_route(
                &state,
                &workspace_id,
                "GET",
                "/health",
                StatusCode::INTERNAL_SERVER_ERROR,
                &detail,
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": { "code": "db_error", "message": "database error" }
                })),
            )
                .into_response();
        }
    };
    let live_port = state.control.supervisor.actual_port(&workspace_id);
    match ws {
        Some(w) => {
            let mcp_name =
                mcp_studio_storage::workspaces::effective_mcp_name(&w.mcp_name, &w.title, &w.slug);
            let mcp_version = if w.mcp_version.is_empty() {
                VERSION.to_string()
            } else {
                w.mcp_version
            };
            let payload = if is_public {
                serde_json::json!({
                    "status": "ok",
                    "version": VERSION,
                    "workspace_id": w.id,
                    "slug": w.slug,
                    "title": w.title,
                    "mcp_name": mcp_name,
                    "mcp_version": mcp_version,
                    "auth_mode": w.auth_mode,
                })
            } else {
                serde_json::json!({
                    "status": "ok",
                    "version": VERSION,
                    "workspace_id": w.id,
                    "slug": w.slug,
                    "title": w.title,
                    "project_dir": w.project_dir,
                    "mcp_name": mcp_name,
                    "mcp_version": mcp_version,
                    "auth_mode": w.auth_mode,
                    "host": w.host,
                    "preferred_port": w.preferred_port,
                    "actual_port": live_port.map(i64::from).or_else(|| rt.and_then(|r| r.actual_port)),
                })
            };
            (StatusCode::OK, Json(payload)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "not_found", "message": "workspace not found" }
            })),
        )
            .into_response(),
    }
}

/// RFC 9728 resource server metadata (no auth; contains public info only).
async fn protected_resource_for(
    State(state): State<SharedState>,
    workspace_id: String,
) -> Response {
    let base = match resource_base(&state, &workspace_id) {
        Ok(b) => b,
        Err(detail) => {
            log_mcp_route(
                &state,
                &workspace_id,
                "GET",
                "/.well-known/oauth-protected-resource",
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("resource_base_error: {detail}"),
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": { "code": "db_error", "message": "database error" }
                })),
            )
                .into_response();
        }
    };
    match auth::protected_resource_metadata(&state.runtime, &workspace_id, &base) {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "not_found", "message": "workspace OAuth is not configured" }
            })),
        )
            .into_response(),
    }
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "code": "not_found", "message": "unknown MCP endpoint" }
        })),
    )
        .into_response()
}

/// Return HTTP `500` (`db_error`) with `Vary: Origin` when workspace CORS evaluation fails (`T-SH.3`).
fn cors_error_response(message: &str) -> Response {
    let resp = (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": { "code": "db_error", "message": message }
        })),
    )
        .into_response();
    apply_response_headers(resp, &[("Vary".into(), "Origin".into())])
}

/// Preflight `OPTIONS /mcp`: answered WITHOUT auth per T-5.7; foreign origin → 403 without ACAO.
async fn mcp_options_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
) -> Response {
    let decision = match evaluate_workspace_cors(&state, &workspace_id, &headers, true) {
        Ok(decision) => decision,
        Err(detail) => {
            log_mcp_route(
                &state,
                &workspace_id,
                "OPTIONS",
                "/mcp",
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("cors_policy_error: {detail}"),
            );
            return cors_error_response("failed to evaluate workspace CORS policy");
        }
    };
    let status = if decision.allowed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::FORBIDDEN
    };
    let resp = Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    apply_response_headers(resp, &decision.headers)
}

async fn oauth_options_for(
    state: State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    path: &'static str,
) -> Response {
    let st = state.0.clone();
    let resp = mcp_options_for(state, workspace_id.clone(), headers).await;
    log_mcp_route(&st, &workspace_id, "OPTIONS", path, resp.status(), "");
    resp
}

async fn with_oauth_cors<F, Fut>(
    state: State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    method: &str,
    path: &str,
    handler: F,
) -> Response
where
    F: FnOnce(State<SharedState>, String) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    let cors_decision = match evaluate_workspace_cors(&state, &workspace_id, &headers, false) {
        Ok(decision) => decision,
        Err(detail) => {
            log_mcp_route(
                &state.0,
                &workspace_id,
                method,
                path,
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("cors_policy_error: {detail}"),
            );
            return cors_error_response("failed to evaluate workspace CORS policy");
        }
    };
    if headers.contains_key("origin") && !cors_decision.allowed {
        let resp = (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": { "code": "cors_denied", "message": "origin not allowed by the workspace CORS policy" }
            })),
        )
            .into_response();
        log_mcp_route(
            &state.0,
            &workspace_id,
            method,
            path,
            resp.status(),
            "cors_denied",
        );
        return apply_response_headers(resp, &cors_decision.headers);
    }
    let st = state.0.clone();
    let resp = handler(state, workspace_id.clone()).await;
    log_mcp_route(&st, &workspace_id, method, path, resp.status(), "");
    apply_response_headers(resp, &cors_decision.headers)
}

fn oauth_get_route<F, Fut>(
    ws: String,
    path: &'static str,
    handler: F,
) -> axum::routing::MethodRouter<SharedState>
where
    F: Fn(State<SharedState>, String) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    let ws_get = ws.clone();
    let ws_opt = ws;
    get(move |state: State<SharedState>, headers: HeaderMap| {
        let ws = ws_get.clone();
        let h = handler.clone();
        async move { with_oauth_cors(state, ws, headers, "GET", path, h).await }
    })
    .options(move |state: State<SharedState>, headers: HeaderMap| {
        let ws = ws_opt.clone();
        async move { oauth_options_for(state, ws, headers, path).await }
    })
}

fn evaluate_workspace_cors(
    state: &AppState,
    workspace_id: &str,
    headers: &HeaderMap,
    is_preflight: bool,
) -> Result<mcp_studio_core::cors::CorsDecision, String> {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let cors_cfg_opt = match state.runtime.cached_cors_config(workspace_id) {
        Ok(cfg) => cfg,
        Err(crate::tools::WorkspaceMetaError::Db(err)) => {
            return Err(record_http_db_error(
                state,
                "failed to load workspace for CORS policy",
                workspace_id,
                err,
            ));
        }
        Err(crate::tools::WorkspaceMetaError::InvalidJson { field, detail }) => {
            return Err(record_http_db_error(
                state,
                &format!("invalid workspace {field}"),
                workspace_id,
                detail,
            ));
        }
    };
    let (cors_cfg, req_headers) = match cors_cfg_opt {
        Some(cfg) => {
            let req_h = match state.runtime.cached_require_headers(workspace_id) {
                Ok(Some(h)) => h,
                Ok(None) => std::sync::Arc::new(Vec::new()),
                Err(crate::tools::WorkspaceMetaError::Db(err)) => {
                    return Err(record_http_db_error(
                        state,
                        "failed to load workspace for CORS policy",
                        workspace_id,
                        err,
                    ));
                }
                Err(crate::tools::WorkspaceMetaError::InvalidJson { field, detail }) => {
                    return Err(record_http_db_error(
                        state,
                        &format!("invalid workspace {field}"),
                        workspace_id,
                        detail,
                    ));
                }
            };
            (cfg, req_h)
        }
        None => (
            std::sync::Arc::new(mcp_studio_core::cors::CorsConfig::default()),
            std::sync::Arc::new(Vec::new()),
        ),
    };
    let public_urls = state
        .runtime
        .cached_public_urls(workspace_id)
        .map_err(|err| {
            record_http_db_error(
                state,
                "failed to load active tunnel URLs for CORS",
                workspace_id,
                err,
            )
        })?;
    Ok(mcp_studio_core::cors::evaluate_cors_with_public_urls(
        &cors_cfg,
        origin,
        &public_urls,
        &req_headers,
        is_preflight,
    ))
}
