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
        control: crate::control::ControlState::new(
            instance,
            cfg.control_plane_tls_mode,
            started_at_ms,
            started_at_ms,
            setup_token,
            logger.clone(),
            trusted_proxy_cidrs,
            cfg.cloudflared_bin.clone(),
        ),
    });
    let weak = Arc::downgrade(&state);
    logger.set_workspace_log_hook(Arc::new(move |ws_id, entry| {
        if let Some(st) = weak.upgrade() {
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

const MAX_TRACE_BODY_PREVIEW: usize = 32 * 1024;
const MAX_TRACE_RESPONSE_CAPTURE: usize = 2 * 1024 * 1024;

fn mask_sensitive_header_value(name: &str, raw_val: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower == "authorization" || lower == "proxy-authorization" {
        if let Some((scheme, _)) = raw_val.trim().split_once(' ') {
            return format!("{scheme} [REDACTED]");
        }
        return "[REDACTED]".to_string();
    }
    if lower == "cookie" || lower == "set-cookie" || crate::logging::is_sensitive_key(&lower) {
        return "[REDACTED]".to_string();
    }
    raw_val.to_string()
}

fn capture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().to_string();
            let raw = v.to_str().unwrap_or("<non-utf8>");
            let safe = mask_sensitive_header_value(&name, raw);
            (name, safe)
        })
        .collect()
}

fn redact_query_string(raw: &str) -> String {
    raw.split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                if crate::logging::is_sensitive_key(k) || k.eq_ignore_ascii_case("code") {
                    format!("{k}=[REDACTED]")
                } else {
                    format!("{k}={v}")
                }
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn format_body_preview(bytes: &[u8], content_type: Option<&str>) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let rendered = if ct.starts_with("application/x-www-form-urlencoded") {
        let raw = String::from_utf8_lossy(bytes);
        redact_query_string(&raw)
    } else if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        crate::observability::redact_json_value(&mut v);
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    if rendered.len() > MAX_TRACE_BODY_PREVIEW {
        let mut end = MAX_TRACE_BODY_PREVIEW;
        while end > 0 && !rendered.is_char_boundary(end) {
            end -= 1;
        }
        (rendered[..end].to_string(), true)
    } else {
        (rendered, false)
    }
}

fn extract_rpc_method(path: &str, body: &[u8]) -> Option<String> {
    if path != "/mcp" || body.is_empty() {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    let method = root.get("method")?.as_str()?;
    if method == "tools/call"
        && let Some(tool) = root
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
    {
        return Some(format!("{method}:{tool}"));
    }
    Some(method.to_string())
}

async fn trace_mcp_http(
    State((state, workspace_id)): State<(SharedState, String)>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let started = std::time::Instant::now();
    let ts_ms = now_ms();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(redact_query_string);
    let request_headers = capture_headers(req.headers());
    let req_ct = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (parts, body) = req.into_parts();
    let max_read = state.max_body.saturating_add(2);
    let (req_bytes, read_overflow) = match axum::body::to_bytes(body, max_read).await {
        Ok(b) => (b, false),
        Err(_) => (axum::body::Bytes::new(), true),
    };

    let rpc_method = extract_rpc_method(&path, &req_bytes);
    let (request_body, req_truncated) = if read_overflow {
        ("[request body exceeded max_body limit]".to_string(), true)
    } else {
        format_body_preview(&req_bytes, req_ct.as_deref())
    };
    let request_body_bytes = req_bytes.len();

    let resp = if read_overflow {
        to_response(mcp::HandleResult::error(
            413,
            None,
            -32600,
            "payload too large",
        ))
    } else {
        let rebuilt = Request::from_parts(parts, Body::from(req_bytes));
        next.run(rebuilt).await
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let response_headers = capture_headers(resp.headers());
    let resp_ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (resp_parts, resp_body) = resp.into_parts();
    let resp_bytes = axum::body::to_bytes(resp_body, MAX_TRACE_RESPONSE_CAPTURE)
        .await
        .unwrap_or_default();
    let response_body_bytes = resp_bytes.len();
    let (response_body, resp_truncated) = format_body_preview(&resp_bytes, resp_ct.as_deref());

    let entry = crate::logging::HttpTraceEntry {
        id: state.control.request_traces.next_id(),
        ts: crate::logging::iso_timestamp(ts_ms),
        ts_ms,
        workspace_id: workspace_id.clone(),
        method,
        path,
        query,
        rpc_method,
        status,
        duration_ms,
        request_headers,
        request_body,
        request_body_bytes,
        request_body_truncated: req_truncated,
        response_headers,
        response_body,
        response_body_bytes,
        response_body_truncated: resp_truncated,
    };
    let sse_payload = serde_json::json!({
        "workspace_id": workspace_id,
        "trace": &entry,
    });
    state.control.request_traces.record(entry);
    state
        .control
        .publish_event("workspace.trace", sse_payload.to_string());

    Response::from_parts(resp_parts, Body::from(resp_bytes))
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
            get(move |state| {
                let ws = ws_root.clone();
                async move { workspace_health_for(state, ws).await }
            }),
        )
        .route(
            "/health",
            get(move |state| {
                let ws = ws_health.clone();
                async move { workspace_health_for(state, ws).await }
            }),
        )
        .route(
            "/healthz",
            get(move |state| {
                let ws = ws_healthz.clone();
                async move { workspace_health_for(state, ws).await }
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
                        let accept = headers
                            .get("accept")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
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
/// Never contains a token/secret.
async fn workspace_health_for(State(state): State<SharedState>, workspace_id: String) -> Response {
    let (ws, rt) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ws = mcp_studio_storage::workspaces::get(db.conn(), &workspace_id)
            .ok()
            .flatten();
        let rt = mcp_studio_storage::workspaces::get_runtime(db.conn(), &workspace_id)
            .ok()
            .flatten();
        (ws, rt)
    };
    let live_port = state.control.supervisor.actual_port(&workspace_id);
    match ws {
        Some(w) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "version": VERSION,
                "workspace_id": w.id,
                "slug": w.slug,
                "title": w.title,
                "project_dir": w.project_dir,
                "mcp_name": mcp_studio_storage::workspaces::effective_mcp_name(&w.mcp_name, &w.title, &w.slug),
                "mcp_version": if w.mcp_version.is_empty() { VERSION.to_string() } else { w.mcp_version },
                "auth_mode": w.auth_mode,
                "host": w.host,
                "preferred_port": w.preferred_port,
                "actual_port": live_port.map(i64::from).or_else(|| rt.and_then(|r| r.actual_port)),
            })),
        )
            .into_response(),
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
    let base = resource_base(&state, &workspace_id);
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

/// Preflight `OPTIONS /mcp`: answered WITHOUT auth per T-5.7; foreign origin → 403 without ACAO.
async fn mcp_options_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
) -> Response {
    let decision = evaluate_workspace_cors(&state.runtime, &workspace_id, &headers, true);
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
    let cors_decision = evaluate_workspace_cors(&state.runtime, &workspace_id, &headers, false);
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
    runtime: &ToolRuntime,
    workspace_id: &str,
    headers: &HeaderMap,
    is_preflight: bool,
) -> mcp_studio_core::cors::CorsDecision {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let (cors_cfg, req_headers, public_urls) = {
        let db = mcp_studio_core::lock(&runtime.db);
        let ws = mcp_studio_storage::workspaces::get(db.conn(), workspace_id)
            .ok()
            .flatten();
        let cfg = ws
            .as_ref()
            .map(|w| mcp_studio_core::cors::CorsConfig::from_json(&w.cors_json))
            .unwrap_or_default();
        let req_h: Vec<String> = ws
            .as_ref()
            .and_then(|w| serde_json::from_str(&w.require_headers_json).ok())
            .unwrap_or_default();
        let pub_urls =
            mcp_studio_storage::tunnels::list_active_public_urls(db.conn(), workspace_id)
                .unwrap_or_default();
        (cfg, req_h, pub_urls)
    };
    mcp_studio_core::cors::evaluate_cors_with_public_urls(
        &cors_cfg,
        origin,
        &public_urls,
        &req_headers,
        is_preflight,
    )
}

async fn mcp_post_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Evaluate CORS for browser requests (when an Origin is present). Auth is still required afterwards.
    let cors_decision = evaluate_workspace_cors(&state.runtime, &workspace_id, &headers, false);
    if headers.contains_key("origin") && !cors_decision.allowed {
        let origin = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::FORBIDDEN,
            &format!("cors_denied origin={origin}"),
        );
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                403,
                None,
                -32001,
                "origin not allowed by the workspace CORS policy",
            )),
            &cors_decision.headers,
        );
    }

    if body.len() > state.max_body {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                413,
                None,
                -32600,
                "payload too large",
            )),
            &cors_decision.headers,
        );
    }
    if let Err(e) = mcp::check_content_type(&headers) {
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &format!("bad_content_type={ct}"),
        );
        return apply_response_headers(to_response(e), &cors_decision.headers);
    }

    let now = now_ms();
    let base = resource_base(&state, &workspace_id);
    // Optional Cloudflare Access JWT edge validation (F17: T-17.3) — additional layer, never replaces workspace auth.
    if let Err(d) =
        auth::verify_cf_access_header_with_state(&state, &workspace_id, &headers, now).await
    {
        let st = StatusCode::from_u16(d.status).unwrap_or(StatusCode::UNAUTHORIZED);
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            st,
            &format!("cf_access_denied code={} msg={}", d.code, d.message),
        );
        return apply_response_headers(auth_denied(d), &cors_decision.headers);
    }
    // Auth before touching the core (F3c): all requests, including initialize.
    let principal =
        match auth::authenticate_with_state(&state, &workspace_id, &headers, now, &base).await {
            AuthResult::Allowed(p) => p,
            AuthResult::Denied(d) => {
                let has_auth = headers.contains_key("authorization");
                let st = StatusCode::from_u16(d.status).unwrap_or(StatusCode::UNAUTHORIZED);
                log_mcp_route(
                    &state,
                    &workspace_id,
                    "POST",
                    "/mcp",
                    st,
                    &format!(
                        "auth_denied code={} has_auth={} msg={}",
                        d.code, has_auth, d.message
                    ),
                );
                return apply_response_headers(auth_denied(d), &cors_decision.headers);
            }
        };
    // Required inbound headers & response headers + per-workspace CORS (F3b/F5).
    let (require_headers, mut response_headers) =
        workspace_headers(&state.runtime, &principal.workspace_id);
    response_headers.extend(cors_decision.headers);
    if let Some(missing) = check_required_headers(&headers, &require_headers) {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                400,
                None,
                -32600,
                &format!("required header missing: {missing}"),
            )),
            &response_headers,
        );
    }

    let binding = format!(
        "{}:{}:{:?}",
        principal.workspace_id, principal.subject, principal.kind
    );

    let parsed = match mcp::parse(&body) {
        Ok(p) => p,
        Err(e) => return apply_response_headers(to_response(e), &response_headers),
    };

    let req_agent_id_header = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let body_session = extract_body_session_id(&body);

    // initialize: create an ephemeral transport session (`Mcp-Session-Id`) without persisting
    // per-handshake rows in SQLite `mcp_sessions` (stateless clients like Gemini Web re-initialize
    // before every tool call; persistent sessions are claimed via `session_id: string | null`).
    if parsed.method == "initialize" {
        if parsed.is_notification {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    None,
                    -32600,
                    "initialize must have an id",
                )),
                &response_headers,
            );
        }
        if let BodySessionId::Invalid(ref msg) = body_session {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    msg,
                )),
                &response_headers,
            );
        }
        let requested_protocol = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|pv| pv.as_str())
                    .map(str::to_string)
            });
        let negotiated = mcp::negotiate_protocol_version(requested_protocol.as_deref());
        let (name, title, ver, instr) = workspace_identity(&state.runtime, &principal.workspace_id);
        if let BodySessionId::Uuid(ref uuid) = body_session {
            if !is_active_persisted_session(&state, &principal.workspace_id, uuid, now) {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        &format!(
                            "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                        ),
                    )),
                    &response_headers,
                );
            }
            let agent_label = req_agent_id_header
                .clone()
                .unwrap_or_else(|| format!("session:{uuid}"));
            maintain_body_uuid_session(&state, &principal.workspace_id, uuid, &agent_label, now);
        }
        let init_res = mcp::initialize_with_identity(
            &state.sessions,
            &name,
            Some(&title),
            &ver,
            &instr,
            requested_protocol.as_deref(),
            now,
            parsed.req_id.unwrap_or(serde_json::Value::Null),
            &binding,
        );
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::OK,
            &format!(
                "rpc=initialize req_proto={} negotiated={}",
                requested_protocol.as_deref().unwrap_or(""),
                negotiated
            ),
        );
        return apply_response_headers(to_response(init_res), &response_headers);
    }

    // notification (no id) → empty 202.
    if parsed.is_notification {
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::ACCEPTED,
            &format!("notification={}", parsed.method),
        );
        return apply_response_headers(
            to_response(mcp::HandleResult {
                status: 202,
                body: serde_json::json!({}),
                session_id: None,
            }),
            &response_headers,
        );
    }

    if parsed.method != "tools/call" {
        match body_session {
            BodySessionId::Invalid(ref msg) => {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        msg,
                    )),
                    &response_headers,
                );
            }
            BodySessionId::Uuid(ref uuid) => {
                if !is_active_persisted_session(&state, &principal.workspace_id, uuid, now) {
                    return apply_response_headers(
                        to_response(mcp::HandleResult::error(
                            400,
                            parsed.req_id.as_ref(),
                            -32602,
                            &format!(
                                "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                            ),
                        )),
                        &response_headers,
                    );
                }
                let agent_label = req_agent_id_header
                    .clone()
                    .unwrap_or_else(|| format!("session:{uuid}"));
                maintain_body_uuid_session(
                    &state,
                    &principal.workspace_id,
                    uuid,
                    &agent_label,
                    now,
                );
            }
            BodySessionId::Missing | BodySessionId::Null => {
                if let Err(e) = mcp::check_session(&state.sessions, &headers, now, &binding) {
                    return apply_response_headers(to_response(e), &response_headers);
                }
            }
        }
    }

    let resp = match parsed.method.as_str() {
        "ping" => to_response(mcp::ping_result(parsed.req_id)),
        "tools/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let mut list_val = tools::tools_list_json_filtered(
                &state.runtime,
                &principal.workspace_id,
                &principal.scopes,
            );
            let upstream_tools = state.control.proxy.aggregated_tools_json(
                &state,
                &principal.workspace_id,
                &principal.scopes,
            );
            if let Some(arr) = list_val.get_mut("tools").and_then(|v| v.as_array_mut()) {
                arr.extend(upstream_tools);
            }
            to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), list_val))
        }
        "prompts/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            to_response(mcp::HandleResult::ok(
                parsed.req_id.as_ref(),
                crate::mcp_guides::prompts_list_json(),
            ))
        }
        "prompts/get" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let params = crate::mcp::extract_params(&body).unwrap_or(serde_json::Value::Null);
            let Some(prompt_name) = params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        "prompts/get requires 'name'",
                    )),
                    &response_headers,
                );
            };
            match crate::mcp_guides::prompt_get_json(prompt_name, params.get("arguments")) {
                Ok(res) => to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                Err(msg) => to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    &msg,
                )),
            }
        }
        "resources/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            to_response(mcp::HandleResult::ok(
                parsed.req_id.as_ref(),
                crate::mcp_guides::resources_list_json(),
            ))
        }
        "resources/read" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let params = crate::mcp::extract_params(&body).unwrap_or(serde_json::Value::Null);
            let Some(uri) = params
                .get("uri")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        "resources/read requires 'uri'",
                    )),
                    &response_headers,
                );
            };
            if uri == "mcp-studio://profile/active" {
                let res = build_active_profile_resource(&state.runtime, &workspace_id);
                return apply_response_headers(
                    to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                    &response_headers,
                );
            }
            match crate::mcp_guides::resource_read_json(uri) {
                Ok(res) => to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                Err(msg) => to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    &msg,
                )),
            }
        }
        "tools/call" => {
            // AUD-22: `session_id` in request body takes strict precedence (ignoring `Mcp-Session-Id`
            // header when present). When `session_id` is `null`, reuse any persistent session already
            // bound to the transport `Mcp-Session-Id` header before minting a new UUID so parallel
            // turn-1 calls do not create duplicate sessions. Reject unknown/expired client-invented
            // UUIDs, and defer DB upsert until after auth/scope/policy/quota/delegation checks pass.
            let req_hdr_sid = headers
                .get(mcp::SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (resolved_existing_sid, replace_stale_header_binding) = match body_session {
                BodySessionId::Missing => {
                    return apply_response_headers(
                        to_response(mcp::HandleResult::error(
                            400,
                            parsed.req_id.as_ref(),
                            -32602,
                            "missing required 'session_id': pass your existing session UUID string, or pass null on your first call to claim a new session",
                        )),
                        &response_headers,
                    );
                }
                BodySessionId::Invalid(msg) => {
                    return apply_response_headers(
                        to_response(mcp::HandleResult::error(
                            400,
                            parsed.req_id.as_ref(),
                            -32602,
                            &msg,
                        )),
                        &response_headers,
                    );
                }
                BodySessionId::Null => {
                    if let Some(ref hsid) = req_hdr_sid
                        && let Some(bound_uuid) =
                            state.sessions.peek_persistent_id(hsid, &binding, now)
                    {
                        if is_active_persisted_session(
                            &state,
                            &principal.workspace_id,
                            &bound_uuid,
                            now,
                        ) {
                            (Some(bound_uuid), false)
                        } else {
                            (None, true)
                        }
                    } else {
                        (None, false)
                    }
                }
                BodySessionId::Uuid(uuid) => {
                    if !is_active_persisted_session(&state, &principal.workspace_id, &uuid, now) {
                        return apply_response_headers(
                            to_response(mcp::HandleResult::error(
                                400,
                                parsed.req_id.as_ref(),
                                -32602,
                                &format!(
                                    "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                                ),
                            )),
                            &response_headers,
                        );
                    }
                    (Some(uuid), false)
                }
            };
            let pre_auth_session_id = resolved_existing_sid.as_deref().unwrap_or("");
            let effective_agent_id = req_agent_id_header.clone().unwrap_or_else(|| {
                if pre_auth_session_id.is_empty() {
                    "session:pending".to_string()
                } else {
                    format!("session:{pre_auth_session_id}")
                }
            });

            // Scope + tool allowlist/denylist are checked BEFORE queue / proxy.
            let called_name = tool_name(&body);
            let is_upstream = called_name.as_deref().is_some_and(|n| {
                state
                    .control
                    .proxy
                    .is_upstream_tool(&state, &principal.workspace_id, n)
            });
            if let Some(name) = called_name.as_deref() {
                let needed_scope = if is_upstream {
                    if state.control.proxy.is_upstream_tool_read_only(
                        &state,
                        &principal.workspace_id,
                        name,
                    ) {
                        "tools:read"
                    } else {
                        "proxy:write"
                    }
                } else {
                    auth::required_scope(name)
                };
                if let Err(d) = auth::check_scope(&principal, needed_scope) {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                if !state.runtime.is_tool_allowed(&principal.workspace_id, name) {
                    return apply_response_headers(
                        auth_denied(AuthDenied {
                            status: 403,
                            code: "tool_denied",
                            message: "tool not allowed by the workspace policy".into(),
                            challenge: None,
                        }),
                        &response_headers,
                    );
                }
                // Phase 17 (T-17.2): evaluate deterministic workspace Policy DSL before admission to queue.
                {
                    let (arg_path, arg_branch) = extract_body_path_and_branch(&body);
                    let effective_branch = arg_branch
                        .or_else(|| state.runtime.workspace_git_branch(&principal.workspace_id));
                    let pctx = mcp_studio_core::policy::PolicyContext {
                        agent_id: Some(&effective_agent_id),
                        session_source: Some(mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID),
                        tool: name,
                        path: arg_path.as_deref(),
                        branch: effective_branch.as_deref(),
                        now_ms: now,
                    };
                    let decision = state
                        .runtime
                        .evaluate_policy_dsl(&principal.workspace_id, &pctx);
                    if !decision.allowed {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "policy_denied",
                                message: decision.reason,
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                }
                // Phase 18 (T-18.2): enforce per-workspace resource & rate-budget quotas before queue admission.
                if let Err(v) = state
                    .runtime
                    .check_workspace_quota(&principal.workspace_id, now)
                {
                    let quota_payload = serde_json::json!({
                        "event": "quota.exceeded",
                        "workspace_id": principal.workspace_id,
                        "resource": v.resource,
                        "limit": v.limit,
                        "current": v.current,
                        "retry_after_secs": v.retry_after_secs,
                    })
                    .to_string();
                    state
                        .control
                        .publish_event("quota.exceeded", quota_payload.clone());
                    crate::observability::dispatch_webhooks_for_event(
                        &state,
                        Some(&principal.workspace_id),
                        "quota.exceeded",
                        quota_payload,
                    );
                    return apply_response_headers(quota_exceeded_response(v), &response_headers);
                }
                // Per-session delegation gate for `knowledge.write` & mutating `memory.*` tools (token scope alone is not enough).
                if matches!(
                    name,
                    "knowledge.write"
                        | "memory.write"
                        | "memory.rename"
                        | "memory.delete"
                        | "memory.onboarding"
                ) {
                    let delegated = if pre_auth_session_id.is_empty() {
                        false
                    } else {
                        let conn = mcp_studio_core::lock(&state.runtime.db);
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                            conn.conn(),
                            &principal.workspace_id,
                            pre_auth_session_id,
                            now,
                        )
                        .unwrap_or(false)
                    };
                    if !delegated {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "knowledge_write_not_delegated",
                                message: "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard".into(),
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                }
                // Per-session delegation gate for ticket creation/deletion/freeze & plan promotion.
                if crate::tools::requires_ticket_create_delegation(name) {
                    let delegated = if pre_auth_session_id.is_empty() {
                        false
                    } else {
                        let conn = mcp_studio_core::lock(&state.runtime.db);
                        mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                            conn.conn(),
                            &principal.workspace_id,
                            pre_auth_session_id,
                            now,
                        )
                        .unwrap_or(false)
                    };
                    if !delegated {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "ticket_create_not_delegated",
                                message: "session does not have ticket.create delegation (required for ticket.create/delete/freeze and plan.create/update/promote); grant it from the workspace Connected Sessions panel in the dashboard".into(),
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                }
                // Phase 10 (T-10.3): enforce per-step scope, Policy DSL, knowledge.write delegation & job binary policy on `batch.exec`.
                if name == "batch.exec"
                    && let Err(d) = check_batch_steps_auth(
                        &state,
                        &principal,
                        &effective_agent_id,
                        pre_auth_session_id,
                        now,
                        &body,
                    )
                {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                // Phase 9 (D28 / T-9.6): enforce forbidden binary blocklist & dynamic `cmd:{program}` scope on job.start.
                if name == "job.start"
                    && let Some(prog) = tool_arg_str(&body, "program")
                {
                    if mcp_studio_core::policy::is_forbidden_job_program(&prog) {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "policy_denied",
                                message: format!(
                                    "program '{prog}' is blocked by the background job security policy"
                                ),
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                    if principal.kind != auth::PrincipalKind::Open {
                        let cmd_scope = format!("cmd:{prog}");
                        if let Err(d) = auth::check_scope(&principal, &cmd_scope) {
                            return apply_response_headers(auth_denied(d), &response_headers);
                        }
                    }
                }
            }
            let (effective_session_id, newly_claimed) = match resolved_existing_sid {
                Some(sid) => (sid, false),
                None => {
                    let candidate = mcp_studio_storage::mcp_sessions::new_uuid();
                    if let Some(ref hsid) = req_hdr_sid
                        && let Some((bound, newly_bound)) = state.sessions.bind_persistent_id(
                            hsid,
                            &binding,
                            now,
                            candidate.clone(),
                            replace_stale_header_binding,
                        )
                    {
                        (bound, newly_bound)
                    } else {
                        (candidate, true)
                    }
                }
            };
            let agent_id = req_agent_id_header
                .clone()
                .unwrap_or_else(|| format!("session:{effective_session_id}"));
            maintain_body_uuid_session(
                &state,
                &principal.workspace_id,
                &effective_session_id,
                &agent_id,
                now,
            );
            if newly_claimed {
                state.control.publish_event(
                    "workspace.session_updated",
                    serde_json::json!({ "workspace_id": principal.workspace_id }).to_string(),
                );
            }
            let call_started = std::time::Instant::now();
            let before_saved = {
                let m = state.runtime.metrics_for(&principal.workspace_id);
                m.total_target_file_bytes
                    .saturating_sub(m.total_patch_bytes)
            };
            match crate::mcp::extract_params(&body) {
                Ok(params) => {
                    if is_upstream && let Some(name) = called_name {
                        let mut args = params
                            .get("arguments")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({}));
                        if let Some(obj) = args.as_object_mut() {
                            obj.remove("session_id");
                            obj.remove("session-id");
                        }
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string())
                            .or_else(|| {
                                args.get("idempotency_key")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                            });
                        let st_bg = state.clone();
                        let ws_bg = principal.workspace_id.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            st_bg.control.proxy.call_upstream_tool(
                                &st_bg,
                                &ws_bg,
                                &name,
                                &args,
                                idem.as_deref(),
                                now,
                            )
                        })
                        .await;
                        let dur_ms = call_started.elapsed().as_millis() as u64;
                        match res {
                            Ok(Ok(mut val)) => {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert(
                                        "session_id".to_string(),
                                        serde_json::Value::String(effective_session_id.clone()),
                                    );
                                }
                                let out_bytes = val.to_string().len();
                                state.runtime.record_tool_usage_analytics(
                                    &principal.workspace_id,
                                    &agent_id,
                                    &effective_session_id,
                                    body.len(),
                                    out_bytes,
                                    0,
                                    dur_ms,
                                    now_ms(),
                                );
                                to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), val))
                            }
                            Ok(Err(e)) => {
                                let msg = format!("{}: {}", e.code, e.message);
                                state.runtime.record_tool_usage_analytics(
                                    &principal.workspace_id,
                                    &agent_id,
                                    &effective_session_id,
                                    body.len(),
                                    msg.len(),
                                    0,
                                    dur_ms,
                                    now_ms(),
                                );
                                to_response(mcp::HandleResult {
                                    status: 200,
                                    body: serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": parsed.req_id.clone().unwrap_or(serde_json::Value::Null),
                                        "error": {
                                            "code": -32000,
                                            "message": msg,
                                            "data": {
                                                "code": e.code,
                                                "session_id": effective_session_id,
                                            }
                                        }
                                    }),
                                    session_id: None,
                                })
                            }
                            Err(_) => to_response(mcp::HandleResult {
                                status: 200,
                                body: serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": parsed.req_id.clone().unwrap_or(serde_json::Value::Null),
                                    "error": {
                                        "code": -32603,
                                        "message": "upstream proxy worker failed",
                                        "data": {
                                            "code": "upstream_worker_failed",
                                            "session_id": effective_session_id,
                                        }
                                    }
                                }),
                                session_id: None,
                            }),
                        }
                    } else {
                        let res = tools::call_agent_in_workspace_with_session(
                            &state.runtime,
                            &principal.workspace_id,
                            &agent_id,
                            Some(&effective_session_id),
                            &params,
                        )
                        .await;
                        if let Ok(ref val) = res
                            && let Some(name) = called_name.as_deref()
                        {
                            match name {
                                "ticket.request" => {
                                    let ev_payload = serde_json::json!({
                                        "workspace_id": principal.workspace_id,
                                        "ticket_id": val.get("ticket_id"),
                                        "state": val.get("state"),
                                        "urgency": val.get("urgency"),
                                        "created_by_session_id": val.get("created_by_session_id"),
                                    })
                                    .to_string();
                                    state
                                        .control
                                        .publish_event("ticket.requested", ev_payload.clone());
                                    state.control.publish_event("ticket.updated", ev_payload);
                                }
                                "ticket.approve_request"
                                | "ticket.reject_request"
                                | "ticket.release_ownership"
                                | "ticket.create"
                                | "ticket.claim"
                                | "ticket.release"
                                | "ticket.update"
                                | "ticket.delete" => {
                                    state.control.publish_event(
                                        "ticket.updated",
                                        serde_json::json!({
                                            "workspace_id": principal.workspace_id,
                                            "ticket_id": val.get("ticket_id"),
                                            "state": val.get("state"),
                                            "tool": name,
                                        })
                                        .to_string(),
                                    );
                                }
                                _ => {}
                            }
                        }
                        let dur_ms = call_started.elapsed().as_millis() as u64;
                        let out_bytes = match &res {
                            Ok(v) => v.to_string().len(),
                            Err(e) => e.message.len(),
                        };
                        let after_saved = {
                            let m = state.runtime.metrics_for(&principal.workspace_id);
                            m.total_target_file_bytes
                                .saturating_sub(m.total_patch_bytes)
                        };
                        let delta_saved = after_saved.saturating_sub(before_saved);
                        state.runtime.record_tool_usage_analytics(
                            &principal.workspace_id,
                            &agent_id,
                            &effective_session_id,
                            body.len(),
                            out_bytes,
                            delta_saved,
                            dur_ms,
                            now_ms(),
                        );
                        to_response_with_notices(
                            parsed.req_id,
                            res,
                            &state.runtime,
                            &principal.workspace_id,
                            &agent_id,
                            Some(&effective_session_id),
                        )
                    }
                }
                Err(e) => to_response(e),
            }
        }
        other => to_response(mcp::HandleResult::error(
            200,
            parsed.req_id.as_ref(),
            -32601,
            &format!("unknown method '{other}' (tool registry: tools/list)"),
        )),
    };
    log_mcp_route(
        &state,
        &workspace_id,
        "POST",
        "/mcp",
        resp.status(),
        &format!("rpc={}", parsed.method),
    );
    apply_response_headers(resp, &response_headers)
}

fn is_active_persisted_session(
    state: &AppState,
    workspace_id: &str,
    session_id: &str,
    now: i64,
) -> bool {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    mcp_studio_storage::mcp_sessions::get_session(conn.conn(), workspace_id, session_id)
        .ok()
        .flatten()
        .is_some_and(|rec| rec.expires_at > now)
}

fn maintain_body_uuid_session(
    state: &AppState,
    workspace_id: &str,
    session_id: &str,
    agent_label: &str,
    now: i64,
) {
    let reopened = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let reopened =
            match mcp_studio_storage::mcp_sessions::expire_idle_sessions(conn.conn(), now) {
                Ok((_, pairs)) => pairs,
                Err(e) => {
                    state.control.logger.warn(
                        "expire_idle_sessions failed",
                        &[crate::logging::field("error", &e.to_string())],
                    );
                    Vec::new()
                }
            };
        if let Err(e) = mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            workspace_id,
            session_id,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some(agent_label),
            mcp::PROTOCOL_VERSION,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        ) {
            state.control.logger.warn(
                "upsert_session failed",
                &[crate::logging::field("error", &e.to_string())],
            );
        }
        reopened
    };
    if !reopened.is_empty() {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        for (ws_id, tid) in reopened {
            // Best-effort buffer discard when an idle session expires and its ticket reopens.
            let _ = ve.discard_buffer(&ws_id, &tid);
        }
    }
}

/// Tool name in `tools/call` (None when params are invalid).
fn tool_name(body: &[u8]) -> Option<String> {
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    root.get("params")?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

fn tool_arg_str(body: &[u8], key: &str) -> Option<String> {
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    root.get("params")?
        .get("arguments")?
        .get(key)?
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_args_path_and_branch(
    args: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>) {
    let Some(obj) = args.and_then(|v| v.as_object()) else {
        return (None, None);
    };
    let path = ["path", "file_path", "file", "target_path"]
        .iter()
        .find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let branch = ["branch", "base_branch", "head_branch"]
        .iter()
        .find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    (path, branch)
}

fn extract_body_path_and_branch(body: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, None);
    };
    extract_args_path_and_branch(root.get("params").and_then(|p| p.get("arguments")))
}

enum BodySessionId {
    Missing,
    Null,
    Uuid(String),
    Invalid(String),
}

/// Extract `session_id` (or legacy `session-id`) from the JSON-RPC body (checks
/// `params.arguments`, `params`, and top-level). Accepts `null` or canonical UUID string.
fn extract_body_session_id(body: &[u8]) -> BodySessionId {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return BodySessionId::Missing;
    };
    let raw = root
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("session_id").or_else(|| a.get("session-id")))
        .or_else(|| {
            root.get("params")
                .and_then(|p| p.get("session_id").or_else(|| p.get("session-id")))
        })
        .or_else(|| root.get("session_id").or_else(|| root.get("session-id")));
    let Some(val) = raw else {
        return BodySessionId::Missing;
    };
    if val.is_null() {
        return BodySessionId::Null;
    }
    let Some(s) = val.as_str() else {
        return BodySessionId::Invalid(
            "session_id must be a valid UUID string or null".to_string(),
        );
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return BodySessionId::Invalid(
            "session_id cannot be empty; pass null to claim a new session or a valid UUID"
                .to_string(),
        );
    }
    if !mcp_studio_storage::mcp_sessions::is_valid_uuid(trimmed) {
        return BodySessionId::Invalid(format!(
            "session_id '{trimmed}' is not a valid UUID (expected 8-4-4-4-12 hex)"
        ));
    }
    BodySessionId::Uuid(trimmed.to_ascii_lowercase())
}

/// OAuth issuer selection is a trust decision. Use the configured tunnel or
/// listener address, never a request's Host or forwarding headers.
pub(crate) fn resource_base(state: &AppState, workspace_id: &str) -> String {
    let port = state.control.supervisor.actual_port(workspace_id);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Ok(Some(t)) = mcp_studio_storage::tunnels::get_config(db.conn(), workspace_id)
            && t.provider != "none"
        {
            if let Some(pub_url) = t.public_url.as_deref()
                && !pub_url.trim().is_empty()
            {
                return pub_url.trim().trim_end_matches('/').to_string();
            }
            if let Some(hostname) = t.hostname.as_deref()
                && !hostname.trim().is_empty()
            {
                return format!("https://{}", hostname.trim().trim_end_matches('/'));
            }
        }
        if let Ok(Some(ws)) = mcp_studio_storage::workspaces::get(db.conn(), workspace_id) {
            let effective_port = port.or_else(|| {
                ws.preferred_port
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p != 0)
            });
            if let Some(p) = effective_port
                && let Ok(addr) = crate::config::bind_address(&ws.host, p)
            {
                return format!("http://{addr}");
            }
            return format!("http://{}", crate::control::host_bracket(&ws.host));
        }
    }
    format!("http://{}", std::net::Ipv4Addr::LOCALHOST)
}

/// 429 Too Many Requests response with `Retry-After` + JSON-RPC error envelope (F18: T-18.2).
fn quota_exceeded_response(v: mcp_studio_core::policy::QuotaViolation) -> Response {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": {
            "code": -32029,
            "message": v.message,
            "data": {
                "code": "quota_exceeded",
                "resource": v.resource,
                "limit": v.limit,
                "current": v.current,
                "retry_after_secs": v.retry_after_secs,
            }
        }
    });
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("content-type", "application/json")
        .header("retry-after", v.retry_after_secs.to_string())
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32029,"message":"quota exceeded"}}"#,
            )
                .into_response()
        })
}

/// 401/403 response with `WWW-Authenticate` (when present) + JSON-RPC envelope.
fn auth_denied(d: AuthDenied) -> Response {
    let AuthDenied {
        status,
        code,
        message,
        challenge,
    } = d;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": { "code": -32001, "message": message, "data": { "code": code } }
    });
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(ch) = challenge
        && let Ok(v) = axum::http::HeaderValue::from_str(&ch)
    {
        builder = builder.header("www-authenticate", v);
    }
    builder
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        })
}

async fn mcp_fallback(
    State(state): State<SharedState>,
    workspace_id: String,
    request: Request,
) -> Response {
    let method = request.method().as_str().to_string();
    let path = request.uri().path().to_string();
    let resp = if path == "/mcp" {
        to_response(mcp::method_not_allowed())
    } else {
        not_found().await
    };
    log_mcp_route(
        &state,
        &workspace_id,
        &method,
        &path,
        resp.status(),
        "fallback",
    );
    resp
}

fn to_response(res: mcp::HandleResult) -> Response {
    let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    if let Some(sid) = &res.session_id {
        builder = builder.header(SESSION_HEADER, sid);
    }
    if status == StatusCode::ACCEPTED {
        return builder.body(Body::empty()).unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        });
    }
    builder
        .header("content-type", "application/json")
        .body(Body::from(res.body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        })
}

fn check_batch_steps_auth(
    state: &AppState,
    principal: &auth::Principal,
    effective_agent_id: &str,
    effective_session_id: &str,
    now: i64,
    body: &[u8],
) -> Result<(), AuthDenied> {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Ok(());
    };
    let Some(steps) = root
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("steps"))
        .and_then(|s| s.as_array())
    else {
        return Ok(());
    };
    for step in steps {
        let Some(step_name) = step.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if step_name.is_empty() {
            continue;
        }
        let needed = auth::required_scope(step_name);
        auth::check_scope(principal, needed)?;
        if !state
            .runtime
            .is_tool_allowed(&principal.workspace_id, step_name)
        {
            return Err(AuthDenied {
                status: 403,
                code: "tool_denied",
                message: format!(
                    "batch step tool '{step_name}' is not allowed by workspace policy"
                ),
                challenge: None,
            });
        }
        {
            let (arg_path, arg_branch) = extract_args_path_and_branch(step.get("arguments"));
            let effective_branch =
                arg_branch.or_else(|| state.runtime.workspace_git_branch(&principal.workspace_id));
            let pctx = mcp_studio_core::policy::PolicyContext {
                agent_id: Some(effective_agent_id),
                session_source: Some(mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID),
                tool: step_name,
                path: arg_path.as_deref(),
                branch: effective_branch.as_deref(),
                now_ms: now,
            };
            let decision = state
                .runtime
                .evaluate_policy_dsl(&principal.workspace_id, &pctx);
            if !decision.allowed {
                return Err(AuthDenied {
                    status: 403,
                    code: "policy_denied",
                    message: decision.reason,
                    challenge: None,
                });
            }
        }
        if matches!(
            step_name,
            "knowledge.write"
                | "memory.write"
                | "memory.rename"
                | "memory.delete"
                | "memory.onboarding"
        ) {
            let delegated = if effective_session_id.is_empty() {
                false
            } else {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                    conn.conn(),
                    &principal.workspace_id,
                    effective_session_id,
                    now,
                )
                .unwrap_or(false)
            };
            if !delegated {
                return Err(AuthDenied {
                    status: 403,
                    code: "knowledge_write_not_delegated",
                    message: "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard".into(),
                    challenge: None,
                });
            }
        }
        if crate::tools::requires_ticket_create_delegation(step_name) {
            let delegated = if effective_session_id.is_empty() {
                false
            } else {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                    conn.conn(),
                    &principal.workspace_id,
                    effective_session_id,
                    now,
                )
                .unwrap_or(false)
            };
            if !delegated {
                return Err(AuthDenied {
                    status: 403,
                    code: "ticket_create_not_delegated",
                    message: "session does not have ticket.create delegation (required for ticket.create/delete/freeze and plan.create/update/promote); grant it from the workspace Connected Sessions panel in the dashboard".into(),
                    challenge: None,
                });
            }
        }
        if step_name == "job.start"
            && let Some(prog) = step
                .get("arguments")
                .and_then(|a| a.get("program"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if mcp_studio_core::policy::is_forbidden_job_program(prog) {
                return Err(AuthDenied {
                    status: 403,
                    code: "policy_denied",
                    message: format!(
                        "program '{prog}' is blocked by the background job security policy"
                    ),
                    challenge: None,
                });
            }
            if principal.kind != auth::PrincipalKind::Open {
                auth::check_scope(principal, &format!("cmd:{prog}"))?;
            }
        }
    }
    Ok(())
}

fn build_active_profile_resource(runtime: &ToolRuntime, workspace_id: &str) -> serde_json::Value {
    let (
        user_profile,
        proj_dir,
        knowledge_dir,
        changes_since_audit,
        profiling_skipped,
        user_profile_skipped,
    ) = {
        let db = mcp_studio_core::lock(&runtime.db);
        let u = mcp_studio_storage::profile::get_user_profile(db.conn())
            .ok()
            .flatten();
        let ws = mcp_studio_storage::workspaces::get(db.conn(), workspace_id)
            .ok()
            .flatten();
        let dir = ws
            .as_ref()
            .map(|w| w.project_dir.clone())
            .filter(|d| !d.trim().is_empty());
        let kdir = ws
            .as_ref()
            .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
            .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string());
        let c = mcp_studio_storage::profile::get_workspace_audit_changes(db.conn(), workspace_id)
            .unwrap_or(0);
        let sk =
            mcp_studio_storage::profile::is_workspace_profiling_skipped(db.conn(), workspace_id)
                .unwrap_or(false);
        let usk = mcp_studio_storage::profile::is_user_profile_skipped(db.conn()).unwrap_or(false);
        (u, dir, kdir, c, sk, usk)
    };
    let project_mode = if proj_dir.as_deref().is_some_and(|d| {
        crate::knowledges::is_brownfield_project_in(std::path::Path::new(d), &knowledge_dir)
    }) {
        "brownfield"
    } else {
        "greenfield"
    };
    let project_profile = proj_dir.as_deref().and_then(|d| {
        crate::knowledges::read_project_profile_in(std::path::Path::new(d), &knowledge_dir)
            .ok()
            .flatten()
    });
    let audit_due = project_profile
        .as_ref()
        .is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n));
    let compact_digest = mcp_studio_core::profile::build_compact_constitution_digest(
        user_profile.as_ref(),
        project_profile.as_ref(),
        audit_due,
    );
    let payload = serde_json::json!({
        "workspace_id": workspace_id,
        "knowledge_dir": knowledge_dir,
        "project_mode": project_mode,
        "profiling_skipped": profiling_skipped,
        "user_profile_skipped": user_profile_skipped,
        "user_profile": user_profile,
        "project_profile": project_profile,
        "compact_digest": compact_digest,
        "changes_since_audit": changes_since_audit,
        "audit_due": audit_due,
    });
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    serde_json::json!({
        "contents": [
            {
                "uri": "mcp-studio://profile/active",
                "mimeType": "application/json",
                "text": text,
            }
        ]
    })
}

fn workspace_identity(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> (String, String, String, String) {
    let db = mcp_studio_core::lock(&runtime.db);
    let knl_installed = crate::knowledges::is_knl_view_installed();
    let session_hint = "Session contract: every tool call requires `session_id` (string UUID or null). Pass `session_id: null` ONLY on your first tool call to claim a new session UUID; thereafter ALWAYS pass that exact returned `session_id` UUID on every subsequent tool call.";
    let default_kdir = crate::knowledges::KNOWLEDGES_DIR;
    match mcp_studio_storage::workspaces::get(db.conn(), workspace_id) {
        Ok(Some(ws)) => {
            let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
            let workflow_hint = format!(
                "Guided workflow & coding rules (D32/D35/D40):\n\
1. START HERE: Call `workflow.status` first (with `session_id: null` on your first call, then reuse the returned `session_id` UUID on every subsequent call). It returns your `session_role` (`lead_planner` vs `worker`), `current_stage`, `next_recommended_action` (whether to START or WAIT), `ticket_creation_rules`, and `coding_lifecycle`.\n\
2. ROLES, WAITING & WORKER BUG REQUESTS: Only sessions with `ticket.create` delegation enabled in Dashboard -> Connected Sessions (`session_role.role == \"lead_planner\"`) may call `ticket.create`, `ticket.delete`, `ticket.freeze`, `ticket.approve_request`, `ticket.reject_request`, `ticket.release_ownership`, `plan.create`, `plan.update`, or `plan.promote`. Lead Planners must review `tickets.requested` before planning new work. If your session is a `worker` (`can_manage_tickets == false`) and `tickets.ready_to_claim` is empty, WAIT and poll `workflow.status` / `ticket.list` (do NOT call `ticket.create` or `plan.create`). If a worker discovers a real bug outside active ticket scope, submit `ticket.request` (`reason`, `knowledge_refs`, `files`, optional `evidence`/`blocked_ticket_id`, `urgency: \"normal\" | \"emergency\"`; `emergency` max 5 active/session with 1-minute Lead review auto-escalation; creator-owned until done unless Lead calls `ticket.release_ownership`).\n\
3. HOW TO CREATE TICKETS & {kdir}/ RULES (Lead Planner only): Project profiling is MANDATORY for fresh (greenfield) workspaces (cannot be skipped) and required for existing (brownfield) workspaces (study `{kdir}/` if present -> ask user permission to study sources -> present draft & ask about missing items before writing); `profile.set_project` enforces `user_confirmed=true` and `confidence_score>=80`. Global User Profiling is optional only if the user explicitly confirms `yes, skip user-profiling` before calling `profile.skip(scope='user')`. Brownfield workspaces still require tickets: audit the codebase for the user's request, write `{kdir}/` docs (`docs/` for general/technical docs, `features/{{feature_name}}_prd.md`, `features/{{feature_name}}_plan.md`, and `{kdir}/roadmap.md`), then create tickets. Every `ticket.create` requires `title`, `ticket_type` (`feature|refactor|bugfix|cleanup`), `knowledge_refs` (>= 1 existing `{kdir}/...` file), and `files` (`[{{\"op\": \"create|update|delete\", \"path\": \"src/...\", \"symbol\": \"optional_symbol\"}}]`, never `{kdir}/`). Use `plan.create` -> `plan.validate` -> `plan.promote` for >= 2 tickets.\n\
4. WHEN CODING STARTS & EXACT CODING LOOP: NEVER edit or create source files before claiming a ticket (`ticket.claim`). Once a ticket is claimed by your session: `ticket.claim(ticket_id)` -> `ticket.update(ticket_id, state=\"in_progress\")` -> `buffer.open(ticket_id, path)` (optional `expires_in_ms`, default 10 min, max 30 min, auto-renews) -> `symbol.replace`/`symbol.insert`/`symbol.rename`/`symbol.delete` or `buffer.patch` -> `ticket.check()` -> `buffer.commit(ticket_id)` -> `ticket.update(ticket_id, state=\"review\")` -> `ticket.update(ticket_id, state=\"done\")`.\n\
5. BUILT-IN SKILLS: Read MCP prompts (`mcp-studio-workflow`, `mcp-studio-ticket-rules`, `mcp-studio-coding-loop`, `mcp-studio-worker-sync`) or resources (`mcp-studio://skills/*`) for full examples."
            );
            let mut instructions = ws.mcp_instructions;
            if knl_installed && ws.symbol_source != "treesitter" {
                let hint = format!(
                    "knl-view is installed: prioritize `knl-view` first for symbol/graph tracing (`knl-view sources trace`) and `{kdir}/` synchronization (`knl-view sources sync`, D22/D30)."
                );
                if instructions.is_empty() {
                    instructions = hint;
                } else if !instructions.contains("knl-view") {
                    instructions = format!("{instructions}\n\n{hint}");
                }
            }
            if instructions.is_empty() {
                instructions = workflow_hint;
            } else if !instructions.contains("workflow.status") {
                instructions = format!("{instructions}\n\n{workflow_hint}");
            }
            if !instructions.contains("session_id") {
                instructions = format!("{instructions}\n\n{session_hint}");
            }
            let user_profile = mcp_studio_storage::profile::get_user_profile(db.conn())
                .ok()
                .flatten();
            let changes_since_audit =
                mcp_studio_storage::profile::get_workspace_audit_changes(db.conn(), workspace_id)
                    .unwrap_or(0);
            if kdir != default_kdir {
                instructions = format!(
                    "{instructions}\n\nWorkspace Knowledge Directory: `{kdir}/` (use `{kdir}/...` instead of `{default_kdir}/...` for `knowledge.*`, `project-profile.md`, and `knowledge_refs`)."
                );
            }
            let project_profile = if ws.project_dir.trim().is_empty() {
                None
            } else {
                crate::knowledges::read_project_profile_in(
                    std::path::Path::new(&ws.project_dir),
                    &kdir,
                )
                .ok()
                .flatten()
            };
            let audit_due = project_profile
                .as_ref()
                .is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n));
            let digest = mcp_studio_core::profile::build_compact_constitution_digest(
                user_profile.as_ref(),
                project_profile.as_ref(),
                audit_due,
            );
            if !digest.is_empty() {
                instructions =
                    format!("{instructions}\n\nActive Profile & Constitution (D41):\n{digest}");
            }
            let title = if ws.title.trim().is_empty() {
                mcp::SERVER_NAME.to_string()
            } else {
                ws.title.trim().to_string()
            };
            let resolved_name =
                mcp_studio_storage::workspaces::effective_mcp_name(&ws.mcp_name, &title, &ws.slug);
            let name = if resolved_name.is_empty() {
                mcp::SERVER_NAME.to_string()
            } else {
                resolved_name
            };
            (
                name,
                title,
                if ws.mcp_version.is_empty() {
                    VERSION.to_string()
                } else {
                    ws.mcp_version
                },
                instructions,
            )
        }
        _ => (
            mcp::SERVER_NAME.to_string(),
            mcp::SERVER_NAME.to_string(),
            VERSION.to_string(),
            if knl_installed {
                format!(
                    "knl-view is installed: prioritize `knl-view` first for symbol/graph tracing (`knl-view sources trace`) and `{default_kdir}/` synchronization (`knl-view sources sync`, D22/D30).\n\n{session_hint}"
                )
            } else {
                session_hint.to_string()
            },
        ),
    }
}

fn workspace_headers(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> (Vec<String>, Vec<(String, String)>) {
    let db = mcp_studio_core::lock(&runtime.db);
    let Ok(Some(ws)) = mcp_studio_storage::workspaces::get(db.conn(), workspace_id) else {
        return (Vec::new(), Vec::new());
    };
    let req: Vec<String> = serde_json::from_str(&ws.require_headers_json).unwrap_or_default();
    let resp: Vec<(String, String)> = serde_json::from_str::<
        std::collections::HashMap<String, String>,
    >(&ws.response_headers_json)
    .unwrap_or_default()
    .into_iter()
    .collect();
    (req, resp)
}

fn check_required_headers<'a>(headers: &HeaderMap, required: &'a [String]) -> Option<&'a str> {
    for name in required {
        let present = headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty());
        if !present {
            return Some(name.as_str());
        }
    }
    None
}

fn apply_response_headers(mut resp: Response, extra: &[(String, String)]) -> Response {
    for (k, v) in extra {
        if let (Ok(name), Ok(val)) = (
            axum::http::header::HeaderName::from_bytes(k.as_bytes()),
            axum::http::header::HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }
    resp
}

/// tools/call: result wrapped in the MCP envelope + piggyback notices (D23).
fn to_response_with_notices(
    req_id: Option<serde_json::Value>,
    result: Result<serde_json::Value, mcp_studio_core::queue::ToolFailure>,
    runtime: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Response {
    let notices = tools::pending_notices_for_workspace_with_session(
        runtime,
        workspace_id,
        agent_id,
        session_id,
    );
    let operator_notes =
        tools::pending_operator_notes_for_workspace(runtime, workspace_id, agent_id, session_id);
    let max_chars = runtime.max_tool_answer_chars();
    let (body, _is_error) = match result {
        Ok(mut v) => {
            let mut extra_session_block: Option<serde_json::Value> = None;
            if let Some(sid) = session_id {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "session_id".to_string(),
                        serde_json::Value::String(sid.to_string()),
                    );
                } else {
                    extra_session_block = Some(serde_json::json!({
                        "type": "text",
                        "text": serde_json::json!({ "session_id": sid }).to_string(),
                    }));
                }
            }
            let raw_text = v.to_string();
            let (mut bounded_text, truncated) = tools::truncate_utf8_chars(&raw_text, max_chars);
            if truncated && let Some(sid) = session_id {
                let prefix = format!("[session_id={sid}]\n");
                let prefix_chars = prefix.chars().count();
                if max_chars > prefix_chars {
                    let (body_part, _) =
                        tools::truncate_utf8_chars(&raw_text, max_chars - prefix_chars);
                    bounded_text = format!("{prefix}{body_part}");
                }
                extra_session_block = Some(serde_json::json!({
                    "type": "text",
                    "text": serde_json::json!({ "session_id": sid }).to_string(),
                }));
            }
            let mut content = vec![serde_json::json!({ "type": "text", "text": bounded_text })];
            if let Some(block) = extra_session_block {
                content.push(block);
            }
            (
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                    "result": {
                        "session_id": session_id,
                        "content": content,
                        "truncated": truncated,
                        "notices": notices,
                        "_operator_notes": operator_notes,
                    }
                }),
                false,
            )
        }
        Err(f) => (
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                "error": {
                    "code": -32000,
                    "message": f.message,
                    "data": {
                        "code": f.code,
                        "session_id": session_id,
                        "notices": notices,
                        "_operator_notes": operator_notes,
                    }
                }
            }),
            true,
        ),
    };
    to_response(mcp::HandleResult {
        status: 200,
        body,
        session_id: None,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use rusqlite::params;
    use tower::ServiceExt;

    const HOST: &str = "127.0.0.1:9845";

    fn seed_test_session(state: &AppState, sid: &str) {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            auth::default_workspace(),
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some(&format!("session:{sid}")),
            mcp::PROTOCOL_VERSION,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now_ms(),
        )
        .unwrap();
    }

    fn bearer_state(scopes: &[&str]) -> (SharedState, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-http-{}-{}",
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
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = crate::config::Config::default();
        let state = build_state(
            &cfg,
            "/tmp/mcp-studio-http-test",
            runtime.clone(),
            None,
            Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
        );
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let token = {
            let conn = mcp_studio_core::lock(&runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = 'bearer' WHERE id = ?1",
                    params![auth::default_workspace()],
                )
                .unwrap();
            mcp_studio_storage::auth::create_token(
                conn.conn(),
                auth::default_workspace(),
                &scopes,
                None,
                1,
                &runtime.token_pepper,
            )
            .unwrap()
            .plaintext
        };
        (state, token)
    }

    fn request(
        method: Method,
        path: &str,
        token: Option<&str>,
        session: Option<&str>,
    ) -> Request<Body> {
        let body = if method == Method::POST {
            Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            )
        } else {
            Body::empty()
        };
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some(s) = session {
            b = b.header(mcp::SESSION_HEADER, s);
        }
        b.body(body).unwrap()
    }

    fn initialize_body() -> Body {
        Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
    }

    async fn json_body(res: Response) -> serde_json::Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    #[tokio::test]
    async fn mcp_without_token_401_with_www_authenticate() {
        let (state, _token) = bearer_state(&["tools:read"]);
        let app = mcp_router(state.max_body).with_state(state);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(initialize_body())
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let ch = res
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(ch.starts_with("Bearer realm="), "{ch}");
        let j = json_body(res).await;
        assert_eq!(j["error"]["code"], -32001);
    }

    #[tokio::test]
    async fn mcp_with_token_initialize_then_filtered_tools_list() {
        let (state, token) = bearer_state(&["tools:read"]);
        let app = mcp_router(state.max_body).with_state(state);

        // initialize with a token → 200 + session
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // tools/list with session+token → 200, filtered to the tickets:read scope?
        // The token only has tools:read → ticket tools (need tickets:*) are filtered out.
        let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .body(body)
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let j = json_body(res).await;
        let tools = j["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("ticket.") || *n == "job.start" || *n == "job.cancel"),
            "token tools:read must not see ticket or mutation job tools: {names:?}"
        );
        assert!(names.contains(&"job.status"));
        assert!(names.contains(&"job.wait"));
        assert!(names.contains(&"job.list"));
    }

    #[tokio::test]
    async fn mcp_token_insufficient_scope_403() {
        // token without the tools:read scope → tools/list rejected 403
        let (state, token) = bearer_state(&["tickets:read"]);
        let app = mcp_router(state.max_body).with_state(state);
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .body(body)
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn mcp_session_bound_to_other_token_rejected() {
        let (state, token) = bearer_state(&["tools:read"]);
        let app = mcp_router(state.max_body).with_state(state);
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // valid session but no token → 401 (auth first, before the session)
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", None, Some(&sid)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_require_headers_and_response_headers_enforced() {
        let (state, token) = bearer_state(&["tools:read"]);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::set_headers(
                db.conn(),
                auth::default_workspace(),
                Some(r#"{"X-Studio-Ws":"dev"}"#),
                Some(r#"["X-Client-Key"]"#),
                10,
            )
            .unwrap();
        }
        let app = mcp_router(state.max_body).with_state(state);

        // Without the required header → 400 + still carries the workspace response header
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            res.headers()
                .get("x-studio-ws")
                .and_then(|v| v.to_str().ok()),
            Some("dev")
        );

        // With the required header → 200 OK
        let mut req = request(Method::POST, "/mcp", Some(&token), None);
        req.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-client-key"),
            axum::http::header::HeaderValue::from_static("ok-1"),
        );
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("x-studio-ws")
                .and_then(|v| v.to_str().ok()),
            Some("dev")
        );
    }

    #[tokio::test]
    async fn f9_job_cmd_scope_and_operator_notes_piggyback_and_ack() {
        let (state, tok_no_cmd) =
            bearer_state(&["tools:job", "tools:read", "tickets:read", "tickets:write"]);
        state.runtime.start_queue();

        // Create a second token that explicitly includes `cmd:echo`.
        let tok_with_cmd = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::auth::create_token(
                conn.conn(),
                auth::default_workspace(),
                &[
                    "tools:job".into(),
                    "cmd:echo".into(),
                    "tools:read".into(),
                    "tickets:read".into(),
                    "tickets:write".into(),
                ],
                None,
                1,
                &state.runtime.token_pepper,
            )
            .unwrap()
            .plaintext
        };

        let app = mcp_router(state.max_body).with_state(state.clone());

        // Helper to initialize an MCP session for a token
        async fn init_session(app: &Router, tok: &str) -> String {
            let res = app
                .clone()
                .oneshot(request(Method::POST, "/mcp", Some(tok), None))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            res.headers()
                .get(mcp::SESSION_HEADER)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        }

        let sid_no_cmd = init_session(&app, &tok_no_cmd).await;
        let sid_with_cmd = init_session(&app, &tok_with_cmd).await;

        // 1. Token with `tools:job` but WITHOUT `cmd:echo` is denied 403 on job.start(echo)
        let call_no_cmd = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok_no_cmd}"))
            .header(mcp::SESSION_HEADER, &sid_no_cmd)
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "job.start",
                        "arguments": { "session_id": null, "program": "echo", "args": ["hi"] }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(call_no_cmd).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 2. Forbidden shell `sh` is denied 403 policy_denied even with tools:job
        let call_sh = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok_with_cmd}"))
            .header(mcp::SESSION_HEADER, &sid_with_cmd)
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "job.start",
                        "arguments": { "session_id": null, "program": "sh", "args": ["-c", "id"] }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(call_sh).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. Token with `tools:job` + `cmd:echo` succeeds on job.start(echo)
        let call_ok = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok_with_cmd}"))
            .header(mcp::SESSION_HEADER, &sid_with_cmd)
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "job.start",
                        "arguments": { "session_id": null, "program": "echo", "args": ["ok-cmd"] }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(call_ok).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Operator note piggybacked in `_operator_notes`, then auto-acked on `ticket.read`
        let tid = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let t = mcp_studio_storage::tickets::create_ticket_with_refs(
                conn.conn(),
                auth::default_workspace(),
                "Scoped task",
                "desc",
                r#"["src/lib.rs"]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                10,
            )
            .unwrap();
            mcp_studio_storage::tickets::add_ticket_note(
                conn.conn(),
                auth::default_workspace(),
                &t.id,
                "operator",
                mcp_studio_core::tickets::NoteCategory::EarlyAction,
                "Narrow the scope to auth.rs",
                11,
            )
            .unwrap();
            t.id
        };

        let list_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok_with_cmd}"))
            .header(mcp::SESSION_HEADER, &sid_with_cmd)
            .header("x-agent-id", "agent-piggy")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": { "name": "ticket.list", "arguments": { "session_id": null } }
                })
                .to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(list_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let notes = body["result"]["_operator_notes"].as_array().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0]["ticket_id"], tid);
        assert_eq!(notes[0]["note"], "Narrow the scope to auth.rs");

        // Call ticket.read -> auto-acks operator notes so next call has empty `_operator_notes`
        let read_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok_with_cmd}"))
            .header(mcp::SESSION_HEADER, &sid_with_cmd)
            .header("x-agent-id", "agent-piggy")
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": { "name": "ticket.read", "arguments": { "session_id": null, "ticket_id": tid } }
                })
                .to_string(),
            ))
            .unwrap();
        let res = app.oneshot(read_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            body["result"]["_operator_notes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn t9_9_body_session_id_precedence_multi_session_alias_and_idle_reopen() {
        let (state, tok) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
        state.runtime.start_queue();
        let app = mcp_router(state.max_body).with_state(state.clone());

        async fn post_mcp(
            app: &Router,
            tok: &str,
            hdr_sid: Option<&str>,
            payload: serde_json::Value,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .header("x-agent-id", "same-agent");
            if let Some(s) = hdr_sid {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            let res = app
                .clone()
                .oneshot(b.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let sid = res
                .headers()
                .get(mcp::SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                sid,
                serde_json::from_slice(&bytes).unwrap_or_default(),
            )
        }

        let init = |id| serde_json::json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
        let (s1, h1, _) = post_mcp(&app, &tok, None, init(1)).await;
        let (s2, h2, _) = post_mcp(&app, &tok, None, init(2)).await;
        assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
        let (h1, h2) = (h1.unwrap(), h2.unwrap());
        assert_ne!(h1, h2);

        // initialize alone does NOT pollute SQLite `mcp_sessions` with transport header rows
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            assert!(
                mcp_studio_storage::mcp_sessions::get_session(
                    conn.conn(),
                    auth::default_workspace(),
                    &h1,
                )
                .unwrap()
                .is_none()
            );
        }

        // Missing `session_id` on tools/call -> rejected 400 (-32602)
        let (smiss, _, jmiss) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":30,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{}}
            }),
        )
        .await;
        assert_eq!(smiss, StatusCode::BAD_REQUEST);
        assert_eq!(jmiss["error"]["code"], -32602);

        // Passing `session_id: null` claims a fresh UUID v4 session and returns it in the response
        let (_, _, jlist) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":31,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{"session_id":null}}
            }),
        )
        .await;
        let claimed_uuid = jlist["result"]["session_id"].as_str().unwrap().to_string();
        assert!(mcp_studio_storage::mcp_sessions::is_valid_uuid(
            &claimed_uuid
        ));

        // Delegate ticket.create to `claimed_uuid` from dashboard before creating a ticket
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                auth::default_workspace(),
                &claimed_uuid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }
        let (_, _, jc) = post_mcp(&app, &tok, Some(&h1), serde_json::json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"ticket.create","arguments":{"session_id":claimed_uuid,"title":"Scoped","scope":["src/lib.rs"],"knowledge_refs":[".knowledges/plan.md"]}}
        })).await;
        let created_payload = serde_json::from_str::<serde_json::Value>(
            jc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let tid = created_payload["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(jc["result"]["session_id"], claimed_uuid);

        // Reuse server-issued UUID (even across a brand new `initialize` header `h2`) -> stays same session!
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        seed_test_session(&state, uuid);
        let (_, _, jcl) = post_mcp(
            &app,
            &tok,
            Some(&h2),
            serde_json::json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"ticket.claim","arguments":{"session_id":uuid,"ticket_id":tid}}
            }),
        )
        .await;
        let cl = serde_json::from_str::<serde_json::Value>(
            jcl["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(cl["mcp_session_id"], uuid);
        assert_eq!(cl["session_id"], uuid);

        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let rb = mcp_studio_storage::mcp_sessions::get_session(
                conn.conn(),
                auth::default_workspace(),
                uuid,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                rb.session_source,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID
            );
            assert_eq!(
                rb.idle_ttl_ms,
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS
            );
        }

        // session.alias = "Sinta" persists on `uuid` across fresh handshakes
        let (_, _, jal) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"session.alias","arguments":{"session_id":uuid,"alias":"Sinta"}}
            }),
        )
        .await;
        let al = serde_json::from_str::<serde_json::Value>(
            jal["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(al["alias"], "Sinta");

        // Same agent on different session `claimed_uuid` cannot release ticket owned by `uuid`
        let (_, _, jrel) = post_mcp(
            &app,
            &tok,
            Some(&h2),
            serde_json::json!({
                "jsonrpc":"2.0","id":6,"method":"tools/call",
                "params":{"name":"ticket.release","arguments":{"session_id":claimed_uuid,"ticket_id":tid,"reason":"hijack"}}
            }),
        )
        .await;
        assert_eq!(jrel["error"]["data"]["code"], "ticket_not_owned");

        // Invalid non-UUID body `session_id` -> 400
        let (sbad, _, _) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":7,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{"session_id":"bad-uuid"}}
            }),
        )
        .await;
        assert_eq!(sbad, StatusCode::BAD_REQUEST);

        // Idle expiry on `uuid` -> janitor reopens ticket to `open`
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            conn.conn().execute(
                "UPDATE mcp_sessions SET expires_at = 1 WHERE workspace_id = ?1 AND session_key = ?2",
                params![auth::default_workspace(), uuid],
            ).unwrap();
        }
        state.runtime.run_janitor_tick(now_ms()).unwrap();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t =
            mcp_studio_storage::tickets::get_ticket(conn.conn(), auth::default_workspace(), &tid)
                .unwrap()
                .unwrap();
        assert_eq!(t.state, "open");
        assert!(t.owner_agent.is_none());
        assert!(t.mcp_session_id.is_none());
    }

    #[tokio::test]
    async fn f10_http_batch_scope_guard_and_answer_char_truncation() {
        // Token only has `tickets:read` and `tools:read` (no `tickets:write` or `virtual:write`).
        let (state, tok) = bearer_state(&["tickets:read", "tools:read"]);
        state.runtime.set_output_budgets(8_192, 512);
        let tid = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let long_desc = "x".repeat(640);
            mcp_studio_storage::tickets::create_ticket_with_refs(
                conn.conn(),
                auth::default_workspace(),
                "Truncation test ticket",
                &long_desc,
                r#"["src/lib.rs"]"#,
                r#"[".knowledges/plan.md"]"#,
                None,
                10,
            )
            .unwrap()
            .id
        };
        state.runtime.start_queue();
        let app = mcp_router(state.max_body).with_state(state.clone());

        async fn post_mcp(
            app: &Router,
            tok: &str,
            hdr_sid: Option<&str>,
            payload: serde_json::Value,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .header("x-agent-id", "batch-agent");
            if let Some(s) = hdr_sid {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            let res = app
                .clone()
                .oneshot(b.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let sid = res
                .headers()
                .get(mcp::SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                sid,
                serde_json::from_slice(&bytes).unwrap_or_default(),
            )
        }

        let (_, sid, _) = post_mcp(
            &app,
            &tok,
            None,
            serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}
            }),
        )
        .await;
        let h = sid.unwrap();

        // 1. batch.exec containing `ticket.create` (requires `tickets:write`) must be denied 403 at HTTP boundary
        let (st_denied, _, j_denied) = post_mcp(
            &app,
            &tok,
            Some(&h),
            serde_json::json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{
                    "name":"batch.exec",
                    "arguments":{
                        "session_id":null,
                        "steps":[
                            { "name": "ticket.list", "arguments": {} },
                            { "name": "ticket.create", "arguments": { "title": "blocked", "knowledge_refs": [".knowledges/x.md"] } }
                        ]
                    }
                }
            }),
        )
        .await;
        assert_eq!(st_denied, StatusCode::FORBIDDEN);
        assert_eq!(j_denied["error"]["data"]["code"], "forbidden");

        // 2. Read-only batch.exec succeeds and respects `default_max_tool_answer_chars = 512` (min clamp)
        let (st_ok, _, j_ok) = post_mcp(
            &app,
            &tok,
            Some(&h),
            serde_json::json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{
                    "name":"batch.exec",
                    "arguments":{
                        "session_id":null,
                        "return_only_final": false,
                        "steps":[
                            { "name": "ticket.list", "arguments": {} },
                            { "name": "ticket.notices", "arguments": {} },
                            { "name": "ticket.read", "arguments": { "ticket_id": tid } }
                        ]
                    }
                }
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(j_ok["result"]["truncated"], true);
        let text = j_ok["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.chars().count() <= 512);
    }

    #[tokio::test]
    async fn mcp_notification_returns_202_empty_body_without_content_type() {
        let (state, token) = bearer_state(&["tools:read"]);
        let app = mcp_router(state.max_body).with_state(state);

        let init_res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        let notif = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .body(Body::from(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            ))
            .unwrap();
        let res = app.oneshot(notif).await.unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        assert!(
            res.headers().get("content-type").is_none(),
            "202 Accepted must not include content-type header"
        );
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty(), "202 Accepted must have an empty body");
    }

    #[tokio::test]
    async fn mcp_trace_captures_headers_bodies_and_evicts_past_20() {
        let (state, token) = bearer_state(&["tools:read"]);
        let ws_id = auth::default_workspace().to_string();
        let app = mcp_app_for_workspace(ws_id.clone(), state.clone());

        // 1. Initialize request (seq 0)
        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-custom-client", "inspector-init")
            .body(initialize_body())
            .unwrap();
        let init_res = app.clone().oneshot(init_req).await.unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // 2. Send 24 ping requests (total = 25 requests -> oldest 5 must be evicted, keeping 20 newest)
        for seq in 1..=24u32 {
            let ping_req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &sid)
                .header("x-test-seq", seq.to_string())
                .body(Body::from(
                    serde_json::json!({"jsonrpc":"2.0","id":seq + 1,"method":"ping"}).to_string(),
                ))
                .unwrap();
            let res = app.clone().oneshot(ping_req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let traces = state.control.request_traces.recent(&ws_id);
        assert_eq!(
            traces.len(),
            crate::logging::MAX_WORKSPACE_REQUEST_TRACES,
            "trace store must retain at most 20 newest requests"
        );

        // Newest entry is seq 24; oldest retained entry is seq 5 (init + seq 1..=4 evicted)
        let newest = &traces[0];
        let oldest = &traces[traces.len() - 1];
        assert_eq!(newest.method, "POST");
        assert_eq!(newest.path, "/mcp");
        assert_eq!(newest.rpc_method.as_deref(), Some("ping"));
        assert_eq!(newest.status, 200);
        assert!(
            newest
                .request_headers
                .iter()
                .any(|(k, v)| k == "x-test-seq" && v == "24"),
            "newest trace must preserve received custom request headers"
        );
        assert!(
            newest
                .request_headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer [REDACTED]"),
            "authorization header value must be redacted while keeping scheme"
        );
        assert!(
            !newest
                .request_headers
                .iter()
                .any(|(_, v)| v.contains(&token)),
            "raw bearer token must never appear in captured headers"
        );
        assert!(
            newest
                .response_headers
                .iter()
                .any(|(k, v)| k == "content-type" && v.contains("application/json")),
            "response headers must be captured"
        );
        assert!(newest.request_body.contains(r#""method": "ping""#));
        assert!(newest.response_body.contains(r#""result""#));

        assert!(
            oldest
                .request_headers
                .iter()
                .any(|(k, v)| k == "x-test-seq" && v == "5"),
            "oldest retained entry must be seq 5 after 25 total requests"
        );
        assert!(
            !traces.iter().any(|t| t
                .request_headers
                .iter()
                .any(|(k, _)| k == "x-custom-client")),
            "initial request must have been evicted once count exceeded 20"
        );

        state.control.request_traces.clear(&ws_id);
        assert!(state.control.request_traces.recent(&ws_id).is_empty());
    }

    #[tokio::test]
    async fn mcp_knowledge_write_requires_both_scope_and_session_delegation() {
        let (state, token) = bearer_state(&["tools:read", "knowledges:read", "knowledges:write"]);
        state.runtime.start_queue();
        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-kw-proj-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        let ws_id = auth::default_workspace().to_string();
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::update(
                conn.conn(),
                &ws_id,
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    project_dir: Some(proj.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
        }
        let app = mcp_router(state.max_body).with_state(state.clone());

        let init_res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        let kw_sid = "99999999-2222-4333-8444-555555555555";
        seed_test_session(&state, kw_sid);
        let kw_payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "knowledge.write",
                "arguments": { "session_id": kw_sid, "path": "notes.md", "content": "# Delegated\n" }
            }
        });

        // 1. Token has knowledges:write, but session is NOT delegated -> 403 knowledge_write_not_delegated
        let r_denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(kw_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_denied.status(), StatusCode::FORBIDDEN);
        let j_denied = json_body(r_denied).await;
        assert_eq!(
            j_denied["error"]["data"]["code"],
            "knowledge_write_not_delegated"
        );

        // 2. Also blocked via batch.exec without session delegation
        let batch_payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "batch.exec",
                "arguments": {
                    "session_id": kw_sid,
                    "steps": [
                        { "name": "knowledge.write", "arguments": { "path": "notes.md", "content": "# Batch\n" } }
                    ]
                }
            }
        });
        let r_batch_denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(batch_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_batch_denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(r_batch_denied).await["error"]["data"]["code"],
            "knowledge_write_not_delegated"
        );

        // 3. Grant per-session delegation (and satisfy greenfield profiling gate) -> knowledge.write succeeds (200 OK)
        crate::knowledges::write_project_profile(&proj, &Default::default(), now_ms()).unwrap();
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::profile::set_user_profile_skipped(conn.conn(), true, now_ms())
                .unwrap();
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                kw_sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }
        let r_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(kw_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        assert!(proj.join(".knowledges/notes.md").is_file());

        // 4. Revoke delegation -> rejected again (403)
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                kw_sid,
                false,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }
        let r_revoked = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(kw_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_revoked.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(r_revoked).await["error"]["data"]["code"],
            "knowledge_write_not_delegated"
        );

        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn mcp_ticket_lifecycle_requires_both_scope_and_session_delegation() {
        let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
        state.runtime.start_queue();
        let ws_id = auth::default_workspace().to_string();
        let app = mcp_router(state.max_body).with_state(state.clone());

        let init_res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        let lead_sid = "88888888-2222-4333-8444-555555555555";
        let worker_sid = "77777777-2222-4333-8444-555555555555";
        seed_test_session(&state, lead_sid);
        seed_test_session(&state, worker_sid);

        let call_tool = |id: i64, payload: serde_json::Value| {
            let app = app.clone();
            let token = token.clone();
            let sid = sid.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/mcp")
                        .header("host", HOST)
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .header(mcp::SESSION_HEADER, &sid)
                        .body(Body::from(
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "method": "tools/call",
                                "params": payload
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };

        // 1. Token has tickets:write, but undelegated session is rejected 403 `ticket_create_not_delegated`
        //    across ticket.create, ticket.delete, ticket.freeze, plan.create, plan.update, plan.promote, and batch.exec.
        for (idx, payload) in [
            serde_json::json!({
                "name": "ticket.create",
                "arguments": { "session_id": lead_sid, "title": "Blocked", "knowledge_refs": [".knowledges/plan.md"] }
            }),
            serde_json::json!({
                "name": "ticket.delete",
                "arguments": { "session_id": lead_sid, "ticket_id": "t_any", "reason": "cleanup" }
            }),
            serde_json::json!({
                "name": "ticket.freeze",
                "arguments": { "session_id": lead_sid, "ticket_id": "t_any", "reason": "hold" }
            }),
            serde_json::json!({
                "name": "plan.create",
                "arguments": { "session_id": lead_sid, "title": "Blocked Plan" }
            }),
            serde_json::json!({
                "name": "plan.update",
                "arguments": { "session_id": lead_sid, "plan_id": "pl_any", "title": "Updated" }
            }),
            serde_json::json!({
                "name": "plan.promote",
                "arguments": { "session_id": lead_sid, "plan_id": "pl_any" }
            }),
            serde_json::json!({
                "name": "batch.exec",
                "arguments": {
                    "session_id": lead_sid,
                    "steps": [
                        { "name": "ticket.create", "arguments": { "title": "Batch blocked", "knowledge_refs": [".knowledges/plan.md"] } }
                    ]
                }
            }),
        ]
        .into_iter()
        .enumerate()
        {
            let res = call_tool((idx + 2) as i64, payload).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                json_body(res).await["error"]["data"]["code"],
                "ticket_create_not_delegated"
            );
        }

        // 2. Grant ticket.create delegation to lead_sid -> ticket.create, ticket.freeze, and ticket.delete succeed
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                lead_sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }
        let r_create = call_tool(
            20,
            serde_json::json!({
                "name": "ticket.create",
                "arguments": {
                    "session_id": lead_sid,
                    "title": "Delegated ticket",
                    "scope": ["src/lib.rs"],
                    "knowledge_refs": [".knowledges/plan.md"]
                }
            }),
        )
        .await;
        assert_eq!(r_create.status(), StatusCode::OK);
        let created_txt = json_body(r_create).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let tid = serde_json::from_str::<serde_json::Value>(&created_txt).unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. An undelegated worker session CAN still claim and update the ticket
        let r_claim = call_tool(
            21,
            serde_json::json!({
                "name": "ticket.claim",
                "arguments": { "session_id": worker_sid, "ticket_id": tid }
            }),
        )
        .await;
        assert_eq!(r_claim.status(), StatusCode::OK);

        let r_release = call_tool(
            22,
            serde_json::json!({
                "name": "ticket.release",
                "arguments": { "session_id": worker_sid, "ticket_id": tid, "reason": "handoff" }
            }),
        )
        .await;
        assert_eq!(r_release.status(), StatusCode::OK);

        // 4. Delegated lead_sid can freeze and delete the ticket
        let r_freeze = call_tool(
            23,
            serde_json::json!({
                "name": "ticket.freeze",
                "arguments": { "session_id": lead_sid, "ticket_id": tid, "reason": "review" }
            }),
        )
        .await;
        assert_eq!(r_freeze.status(), StatusCode::OK);

        let r_delete = call_tool(
            24,
            serde_json::json!({
                "name": "ticket.delete",
                "arguments": { "session_id": lead_sid, "ticket_id": tid, "reason": "done" }
            }),
        )
        .await;
        assert_eq!(r_delete.status(), StatusCode::OK);

        // 5. Revoke delegation -> ticket.create rejected again (403)
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                lead_sid,
                false,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }
        let r_revoked = call_tool(
            25,
            serde_json::json!({
                "name": "ticket.create",
                "arguments": {
                    "session_id": lead_sid,
                    "title": "Blocked after revoke",
                    "knowledge_refs": [".knowledges/plan.md"]
                }
            }),
        )
        .await;
        assert_eq!(r_revoked.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(r_revoked).await["error"]["data"]["code"],
            "ticket_create_not_delegated"
        );
    }

    #[tokio::test]
    async fn mcp_prompts_resources_and_tool_schemas_guide_agents() {
        let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
        state.runtime.start_queue();
        let app = mcp_router(state.max_body).with_state(state);

        let init_res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let init_json = json_body(init_res).await;
        assert!(init_json["result"]["capabilities"]["prompts"].is_object());
        assert!(init_json["result"]["capabilities"]["resources"].is_object());
        let instr = init_json["result"]["instructions"].as_str().unwrap();
        assert!(instr.contains("workflow.status"));
        assert!(instr.contains("ticket.claim"));

        let post_rpc = |id: i64, method: &str, params: serde_json::Value| {
            let app = app.clone();
            let token = token.clone();
            let sid = sid.clone();
            let method = method.to_string();
            async move {
                app.oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/mcp")
                        .header("host", HOST)
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .header(mcp::SESSION_HEADER, &sid)
                        .body(Body::from(
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "method": method,
                                "params": params
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };

        // 1. tools/list includes full parameter schemas for ticket.create and buffer.open
        let tools_res = post_rpc(2, "tools/list", serde_json::json!({})).await;
        assert_eq!(tools_res.status(), StatusCode::OK);
        let tools_json = json_body(tools_res).await;
        let tools_arr = tools_json["result"]["tools"].as_array().unwrap();
        let tc_schema = tools_arr
            .iter()
            .find(|t| t["name"] == "ticket.create")
            .unwrap();
        assert_eq!(
            tc_schema["inputSchema"]["required"],
            serde_json::json!(["session_id", "title", "files", "knowledge_refs"])
        );
        assert!(
            tc_schema["inputSchema"]["properties"]["files"]["items"]["properties"]["op"]
                .is_object()
        );

        // 2. prompts/list and prompts/get expose built-in workflow & coding skills
        let plist_res = post_rpc(3, "prompts/list", serde_json::json!({})).await;
        assert_eq!(plist_res.status(), StatusCode::OK);
        let plist = json_body(plist_res).await;
        let prompts = plist["result"]["prompts"].as_array().unwrap();
        assert!(prompts.iter().any(|p| p["name"] == "mcp-studio-workflow"));
        assert!(
            prompts
                .iter()
                .any(|p| p["name"] == "mcp-studio-ticket-rules")
        );
        assert!(
            prompts
                .iter()
                .any(|p| p["name"] == "mcp-studio-coding-loop")
        );

        let pget_res = post_rpc(
            4,
            "prompts/get",
            serde_json::json!({ "name": "mcp-studio-ticket-rules", "arguments": { "context": "auth feature" } }),
        )
        .await;
        assert_eq!(pget_res.status(), StatusCode::OK);
        let pget = json_body(pget_res).await;
        let msg_txt = pget["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(msg_txt.contains("knowledge_refs"));
        assert!(msg_txt.contains("Current context: auth feature"));

        // 3. resources/list and resources/read expose readable runbooks
        let rlist_res = post_rpc(5, "resources/list", serde_json::json!({})).await;
        assert_eq!(rlist_res.status(), StatusCode::OK);
        let rlist = json_body(rlist_res).await;
        assert!(
            rlist["result"]["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["uri"] == "mcp-studio://skills/coding-lifecycle")
        );

        let rread_res = post_rpc(
            6,
            "resources/read",
            serde_json::json!({ "uri": "mcp-studio://skills/coding-lifecycle" }),
        )
        .await;
        assert_eq!(rread_res.status(), StatusCode::OK);
        let rread = json_body(rread_res).await;
        let rtext = rread["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(rtext.contains("buffer.open"));
    }

    #[tokio::test]
    async fn f22_worker_bug_request_lead_review_escalation_and_webhook_e2e() {
        use std::io::{Read, Write};
        use std::net::Ipv4Addr;

        let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
        let ws_id = auth::default_workspace().to_string();
        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f22-http-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn buggy_fn() -> i32 { 0 }\npub fn other_fn() -> i32 { 1 }\n",
        )
        .unwrap();

        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                    params![proj.to_string_lossy().as_ref(), ws_id],
                )
                .unwrap();
        }
        state.runtime.start_queue();
        state.runtime.set_allow_private_dev(true);

        // Configure webhook listening for `ticket.emergency`
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (wh_tx, wh_rx) = tokio::sync::oneshot::channel::<String>();
        let _mock_wh = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut data = Vec::new();
                let mut buf = [0u8; 2048];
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
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = wh_tx.send(String::from_utf8_lossy(&data).into_owned());
            }
        });
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let wh = mcp_studio_storage::webhooks::create(
                conn.conn(),
                Some(&ws_id),
                &format!("http://{addr}/hook"),
                &["ticket.emergency".to_string()],
                true,
                now_ms(),
            )
            .unwrap();
            mcp_studio_storage::secrets::put_secret(
                conn.conn(),
                &state.runtime.master_key.key,
                1,
                mcp_studio_storage::secrets::SecretOwnerType::Webhook,
                &wh.id,
                mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
                b"f22-webhook-secret",
                now_ms(),
            )
            .unwrap();
        }

        let mut sse_rx = state.control.subscribe_events();
        let app = mcp_router(state.max_body).with_state(state.clone());
        let init_res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let transport_sid = init_res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let init_json = json_body(init_res).await;
        assert!(
            init_json["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("ticket.request")
        );

        let lead_sid = "11111111-aaaa-4111-8111-111111111111";
        let worker_sid = "22222222-bbbb-4222-8222-222222222222";
        let worker2_sid = "33333333-cccc-4333-8333-333333333333";
        seed_test_session(&state, lead_sid);
        seed_test_session(&state, worker_sid);
        seed_test_session(&state, worker2_sid);

        let call_tool = |id: i64, payload: serde_json::Value| {
            let app = app.clone();
            let token = token.clone();
            let sid = transport_sid.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/mcp")
                        .header("host", HOST)
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .header(mcp::SESSION_HEADER, &sid)
                        .body(Body::from(
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "method": "tools/call",
                                "params": payload
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };

        // Initialize Lead session (delegated) and Worker sessions (undelegated)
        let _ = call_tool(
            2,
            serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": lead_sid } }),
        )
        .await;
        let _ = call_tool(
            3,
            serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": worker_sid } }),
        )
        .await;
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                lead_sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap();
        }

        // 1. AST symbol validation rejects missing symbol on ticket.request
        let bad_sym = call_tool(
            4,
            serde_json::json!({
                "name": "ticket.request",
                "arguments": {
                    "session_id": worker_sid,
                    "title": "Bad sym",
                    "reason": "test",
                    "urgency": "normal",
                    "knowledge_refs": [".knowledges/docs/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "missing_sym" }]
                }
            }),
        )
        .await;
        assert_eq!(
            json_body(bad_sym).await["error"]["data"]["code"],
            "symbol_not_found"
        );

        // 2. Worker submits valid `normal` bugfix request -> succeeds without ticket_create_delegated
        let req_res = call_tool(
            5,
            serde_json::json!({
                "name": "ticket.request",
                "arguments": {
                    "session_id": worker_sid,
                    "title": "Fix buggy_fn return value",
                    "reason": "buggy_fn returns 0 instead of 42",
                    "evidence": "assert_eq!(buggy_fn(), 42) failed",
                    "urgency": "normal",
                    "knowledge_refs": [".knowledges/docs/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "buggy_fn" }]
                }
            }),
        )
        .await;
        assert_eq!(req_res.status(), StatusCode::OK);
        let req_body = json_body(req_res).await;
        let req_data: serde_json::Value =
            serde_json::from_str(req_body["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let req_tid = req_data["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(req_data["state"], "requested");
        assert_eq!(req_data["created_by_session_id"], worker_sid);

        // Verify SSE `ticket.requested` emitted for Dashboard
        let mut saw_requested_sse = false;
        while let Ok((ev, _)) = sse_rx.try_recv() {
            if ev == "ticket.requested" {
                saw_requested_sse = true;
                break;
            }
        }
        assert!(saw_requested_sse, "expected ticket.requested SSE event");

        // 3. Lead Planner receives `ticket_requested` piggyback notice and workflow.status prioritizes review
        let lead_ws = call_tool(
            6,
            serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": lead_sid } }),
        )
        .await;
        let lead_ws_json = json_body(lead_ws).await;
        let notices = lead_ws_json["result"]["notices"].as_array().unwrap();
        assert!(notices.iter().any(|n| n["kind"] == "ticket_requested"));
        let lead_status: serde_json::Value = serde_json::from_str(
            lead_ws_json["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            lead_status["next_recommended_action"]["mode"],
            "review_request"
        );
        assert_eq!(
            lead_status["next_recommended_action"]["tool"],
            "ticket.approve_request"
        );

        // Lead reads request details (`request_reason`, `request_evidence`)
        let read_res = call_tool(
            7,
            serde_json::json!({
                "name": "ticket.read",
                "arguments": { "session_id": lead_sid, "ticket_id": req_tid }
            }),
        )
        .await;
        let read_data: serde_json::Value = serde_json::from_str(
            json_body(read_res).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(read_data["request_urgency"], "normal");
        assert_eq!(
            read_data["request_reason"],
            "buggy_fn returns 0 instead of 42"
        );
        assert_eq!(
            read_data["request_evidence"],
            "assert_eq!(buggy_fn(), 42) failed"
        );

        // Worker cannot bypass Lead review via `ticket.update`
        let bypass_res = call_tool(
            8,
            serde_json::json!({
                "name": "ticket.update",
                "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "open" }
            }),
        )
        .await;
        assert_eq!(
            json_body(bypass_res).await["error"]["data"]["code"],
            "request_review_pending"
        );

        // Lead approves keeping creator ownership (rejecting invalid revised symbol first)
        let bad_app = call_tool(
            90,
            serde_json::json!({
                "name": "ticket.approve_request",
                "arguments": {
                    "session_id": lead_sid,
                    "ticket_id": req_tid,
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "no_such_fn" }]
                }
            }),
        )
        .await;
        assert_eq!(
            json_body(bad_app).await["error"]["data"]["code"],
            "symbol_not_found"
        );

        let app_res = call_tool(
            9,
            serde_json::json!({
                "name": "ticket.approve_request",
                "arguments": { "session_id": lead_sid, "ticket_id": req_tid, "open_to_others": false }
            }),
        )
        .await;
        assert_eq!(app_res.status(), StatusCode::OK);

        // Other worker cannot sabotage or claim creator-locked open ticket via ticket.update
        let sab_cancel = call_tool(
            91,
            serde_json::json!({
                "name": "ticket.update",
                "arguments": { "session_id": worker2_sid, "ticket_id": req_tid, "state": "cancelled" }
            }),
        )
        .await;
        assert_eq!(
            json_body(sab_cancel).await["error"]["data"]["code"],
            "creator_ownership_locked"
        );
        let claim_via_update = call_tool(
            92,
            serde_json::json!({
                "name": "ticket.update",
                "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "claimed" }
            }),
        )
        .await;
        assert_eq!(
            json_body(claim_via_update).await["error"]["data"]["code"],
            "invalid_state"
        );

        // Worker sees `my_priority` claim as action #1, claims it, cannot `ticket.release` or `ticket.update(open)`
        let worker_ws = call_tool(
            10,
            serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": worker_sid } }),
        )
        .await;
        let worker_status: serde_json::Value = serde_json::from_str(
            json_body(worker_ws).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            worker_status["next_recommended_action"]["tool"],
            "ticket.claim"
        );
        assert_eq!(
            worker_status["tickets"]["my_priority"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let claim_res = call_tool(
            11,
            serde_json::json!({ "name": "ticket.claim", "arguments": { "session_id": worker_sid, "ticket_id": req_tid } }),
        )
        .await;
        assert_eq!(claim_res.status(), StatusCode::OK);

        let rel_res = call_tool(
            12,
            serde_json::json!({ "name": "ticket.release", "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "reason": "nope" } }),
        )
        .await;
        assert_eq!(
            json_body(rel_res).await["error"]["data"]["code"],
            "creator_ownership_locked"
        );

        let upd_open = call_tool(
            13,
            serde_json::json!({ "name": "ticket.update", "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "open" } }),
        )
        .await;
        assert_eq!(
            json_body(upd_open).await["error"]["data"]["code"],
            "creator_ownership_locked"
        );

        // 4. Worker submits `emergency` request on `other_fn` -> 1-minute janitor escalation + HMAC webhook
        let emg_res = call_tool(
            14,
            serde_json::json!({
                "name": "ticket.request",
                "arguments": {
                    "session_id": worker_sid,
                    "title": "Fix other_fn emergency",
                    "reason": "production crash in other_fn",
                    "urgency": "emergency",
                    "knowledge_refs": [".knowledges/docs/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "other_fn" }]
                }
            }),
        )
        .await;
        assert_eq!(emg_res.status(), StatusCode::OK);
        let emg_data: serde_json::Value = serde_json::from_str(
            json_body(emg_res).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let emg_tid = emg_data["ticket_id"].as_str().unwrap().to_string();
        let esc_at = emg_data["emergency_at"].as_i64().unwrap();

        let (_, _, escalated) = state.runtime.run_janitor_tick_with_events(esc_at).unwrap();
        assert_eq!(escalated.len(), 1);
        assert_eq!(escalated[0].1, emg_tid);

        for (ews, etid, csid) in escalated {
            crate::observability::dispatch_webhooks_for_event(
                &state,
                Some(ews.as_str()),
                "ticket.emergency",
                serde_json::json!({
                    "workspace_id": ews,
                    "ticket_id": etid,
                    "created_by_session_id": csid,
                    "reason": "lead_review_timeout_60s",
                })
                .to_string(),
            );
        }
        let wh_req = tokio::time::timeout(std::time::Duration::from_secs(3), wh_rx)
            .await
            .expect("expected ticket.emergency webhook delivery")
            .unwrap();
        let wh_lower = wh_req.to_ascii_lowercase();
        assert!(
            wh_lower.contains("x-mcp-studio-event: ticket.emergency"),
            "{wh_req}"
        );
        assert!(
            wh_lower.contains("x-mcp-studio-signature-256: sha256="),
            "{wh_req}"
        );
        assert!(wh_req.contains(&emg_tid));

        // 5. Lead releases ownership on emergency ticket so worker2_sid can claim it
        let rel_own = call_tool(
            15,
            serde_json::json!({
                "name": "ticket.release_ownership",
                "arguments": { "session_id": lead_sid, "ticket_id": emg_tid, "reason": "reassign" }
            }),
        )
        .await;
        assert_eq!(rel_own.status(), StatusCode::OK);

        let w2_claim = call_tool(
            16,
            serde_json::json!({ "name": "ticket.claim", "arguments": { "session_id": worker2_sid, "ticket_id": emg_tid } }),
        )
        .await;
        assert_eq!(w2_claim.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn f23_profile_onboarding_initialize_digest_and_active_resource_e2e() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_f23_e2e_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let (state, token) = bearer_state(&["tools:read", "tickets:read", "knowledges:write"]);
        let ws_id = auth::default_workspace().to_string();
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                    params![dir.to_string_lossy().as_ref(), ws_id],
                )
                .unwrap();
        }
        state.runtime.start_queue();
        let app = mcp_router(state.max_body).with_state(state.clone());

        let post_rpc = |app: Router, body: serde_json::Value, sid: Option<&str>| {
            let auth_hdr = format!("Bearer {token}");
            let sid_owned = sid.map(str::to_string);
            async move {
                let mut b = Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", auth_hdr);
                if let Some(s) = sid_owned {
                    b = b.header(mcp::SESSION_HEADER, s);
                }
                app.oneshot(b.body(Body::from(body.to_string())).unwrap())
                    .await
                    .unwrap()
            }
        };

        // 1. Initialize handshake & verify 7-step onboarding prompt exists
        let init_res = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            }),
            None,
        )
        .await;
        assert_eq!(init_res.status(), StatusCode::OK);
        let http_sid = init_res
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let prompt_res = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": { "name": "mcp-studio-profile-onboarding" }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(prompt_res.status(), StatusCode::OK);
        let prompt_j = json_body(prompt_res).await;
        let prompt_txt = prompt_j["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(prompt_txt.contains("Vision & Core Flow"));
        assert!(prompt_txt.contains("https://github.com/rachmanzz/skills"));
        assert!(prompt_txt.contains("Definition of Done"));

        // 2. First workflow.status -> profile_onboarding
        let wf1_res = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "workflow.status", "arguments": { "session_id": null } }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(wf1_res.status(), StatusCode::OK);
        let wf1_j = json_body(wf1_res).await;
        let wf1: serde_json::Value =
            serde_json::from_str(wf1_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let body_sid = wf1["session_id"].as_str().unwrap().to_string();
        assert_eq!(wf1["current_stage"], "profile_onboarding");
        assert_eq!(wf1["active_profile"]["user_profile_ready"], false);
        assert_eq!(wf1["active_profile"]["project_profile_ready"], false);

        // 3. Save Global User Profile in SQLite (never touches repo .knowledges/)
        let set_u = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "profile.set_user",
                    "arguments": {
                        "session_id": body_sid,
                        "role": "solo_dev",
                        "engineering_maturity": "senior_systems",
                        "autonomy_level": "execute_first",
                        "negative_constraints": ["No premature abstractions"]
                    }
                }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(set_u.status(), StatusCode::OK);
        assert!(!dir.join(".knowledges").exists());

        // Delegate knowledge.write so profile.set_project can write Tier 0 .knowledges/project-profile.md
        let now_test = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                &body_sid,
                true,
                "user",
                Some("op"),
                now_test,
            )
            .unwrap();
        }

        // 4. Save Project Profile (prototype -> production triggers recalibration hint)
        let set_p1 = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "profile.set_project",
                    "arguments": {
                        "session_id": body_sid,
                        "project_type": "backend_service",
                        "phase": "prototype",
                        "stack_familiarity": "intermediate",
                        "principles": ["KISS", "YAGNI", "SRP"],
                        "audit_cadence": "every_change",
                        "audit_skills": ["architecture-and-config-hygiene"],
                        "dod_preset": "prototype",
                        "vision": "Fast Rust MCP server",
                        "user_confirmed": true,
                        "confidence_score": 90
                    }
                }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(set_p1.status(), StatusCode::OK);
        assert!(dir.join(".knowledges/project-profile.md").is_file());
        assert!(dir.join(".knowledges/map.json").is_file());
        assert!(dir.join(".knowledges/README.md").is_file());
        assert!(dir.join("skills-lock.json").is_file());

        let set_p2 = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "profile.set_project",
                    "arguments": {
                        "session_id": body_sid,
                        "phase": "production",
                        "user_confirmed": true,
                        "confidence_score": 95
                    }
                }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(set_p2.status(), StatusCode::OK);
        let p2_j = json_body(set_p2).await;
        let p2_data: serde_json::Value =
            serde_json::from_str(p2_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(
            p2_data["phase_recalibration_hint"]
                .as_str()
                .unwrap()
                .contains("production")
        );

        // 5. Simulate 1 audit-tracked change -> audit_due becomes true
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::profile::record_workspace_audit_change(
                conn.conn(),
                &ws_id,
                now_test,
            )
            .unwrap();
        }

        // 6. Fresh initialize handshake injects compact constitution digest into instructions
        let init2 = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test2", "version": "1.0" } }
            }),
            None,
        )
        .await;
        assert_eq!(init2.status(), StatusCode::OK);
        let init2_j = json_body(init2).await;
        let instr = init2_j["result"]["instructions"].as_str().unwrap();
        assert!(instr.contains("Active Profile & Constitution (D41)"));
        assert!(instr.contains("role=solo_dev"));
        assert!(instr.contains("principles=[KISS>YAGNI>SRP]"));
        assert!(instr.contains("status=DUE NOW"));

        // 7. resources/read mcp-studio://profile/active returns live profile + audit_due=true
        let res_read = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "resources/read",
                "params": { "uri": "mcp-studio://profile/active" }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(res_read.status(), StatusCode::OK);
        let res_j = json_body(res_read).await;
        let res_payload: serde_json::Value =
            serde_json::from_str(res_j["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(res_payload["audit_due"], true);
        assert_eq!(res_payload["user_profile"]["role"], "solo_dev");
        assert_eq!(res_payload["project_profile"]["phase"], "production");

        // 8. profile.mark_audit_done resets audit_due to false
        let mark_done = post_rpc(
            app.clone(),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "profile.mark_audit_done",
                    "arguments": { "session_id": body_sid }
                }
            }),
            Some(&http_sid),
        )
        .await;
        assert_eq!(mark_done.status(), StatusCode::OK);
        let md_j = json_body(mark_done).await;
        let md_data: serde_json::Value =
            serde_json::from_str(md_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(md_data["audit_due"], false);
        assert_eq!(md_data["changes_since_audit"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn aud22_session_id_precedence_no_orphan_and_untruncated_output() {
        let (state, tok) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
        state.runtime.set_output_budgets(8_192, 512);
        state.runtime.start_queue();
        let app = mcp_router(state.max_body).with_state(state.clone());

        async fn post_mcp(
            app: &Router,
            tok: &str,
            hdr_sid: Option<&str>,
            payload: serde_json::Value,
        ) -> (StatusCode, Option<String>, serde_json::Value) {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"));
            if let Some(s) = hdr_sid {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            let res = app
                .clone()
                .oneshot(b.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let sid = res
                .headers()
                .get(mcp::SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                sid,
                serde_json::from_slice(&bytes).unwrap_or_default(),
            )
        }

        let (s_init, h1_opt, _) = post_mcp(
            &app,
            &tok,
            None,
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        )
        .await;
        assert_eq!(s_init, StatusCode::OK);
        let h1 = h1_opt.unwrap();

        // 1. Hallucinated/unknown UUID is rejected 400 (-32602) and does NOT create an orphan row
        let fake_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let (s_fake, _, j_fake) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{"session_id":fake_uuid}}
            }),
        )
        .await;
        assert_eq!(s_fake, StatusCode::BAD_REQUEST);
        assert_eq!(j_fake["error"]["code"], -32602);
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            assert!(
                mcp_studio_storage::mcp_sessions::get_session(
                    conn.conn(),
                    auth::default_workspace(),
                    fake_uuid,
                )
                .unwrap()
                .is_none()
            );
        }

        // 2. Denied call (missing delegation) with session_id: null does NOT create an orphan session
        let (s_deny, _, j_deny) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"ticket.create","arguments":{"session_id":null,"title":"Denied","knowledge_refs":[".knowledges/plan.md"]}}
            }),
        )
        .await;
        assert_eq!(s_deny, StatusCode::FORBIDDEN);
        assert_eq!(
            j_deny["error"]["data"]["code"],
            "ticket_create_not_delegated"
        );
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            assert_eq!(
                mcp_studio_storage::mcp_sessions::list_active_sessions(
                    conn.conn(),
                    auth::default_workspace(),
                    now_ms(),
                )
                .unwrap()
                .len(),
                0
            );
        }

        // 3. Repeated/parallel turn-1 calls with session_id: null and same Mcp-Session-Id header
        //    reuse the exact same persistent UUID (no session proliferation).
        let (s_c1, _, j_c1) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{"session_id":null}}
            }),
        )
        .await;
        assert_eq!(s_c1, StatusCode::OK);
        let claimed = j_c1["result"]["session_id"].as_str().unwrap().to_string();

        let (s_c2, _, j_c2) = post_mcp(
            &app,
            &tok,
            Some(&h1),
            serde_json::json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"ticket.list","arguments":{"session_id":null}}
            }),
        )
        .await;
        assert_eq!(s_c2, StatusCode::OK);
        assert_eq!(j_c2["result"]["session_id"], claimed);

        // 4. Body session_id strictly ignores Mcp-Session-Id header (even invalid/different header)
        let (s_body, _, j_body) = post_mcp(
            &app,
            &tok,
            Some("invalid-header-that-must-be-ignored"),
            serde_json::json!({
                "jsonrpc":"2.0","id":6,"method":"tools/call",
                "params":{"name":"workflow.status","arguments":{"session_id":claimed}}
            }),
        )
        .await;
        assert_eq!(s_body, StatusCode::OK);
        assert_eq!(j_body["result"]["session_id"], claimed);

        // 5. Truncated large response still preserves un-truncated session_id at top & extra block
        assert_eq!(j_body["result"]["truncated"], true);
        let text0 = j_body["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text0.chars().count() <= 512);
        assert!(text0.starts_with(&format!("[session_id={claimed}]\n")));
        let text1 = j_body["result"]["content"][1]["text"].as_str().unwrap();
        assert!(text1.contains(&claimed));
    }

    #[tokio::test]
    async fn f26_workspace_oauth_routes_enforce_cors_and_options_preflight() {
        let (state, _) = bearer_state(&["tools:read"]);
        let ws = auth::default_workspace().to_string();
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let cors_json = serde_json::json!({
                "mode": "custom",
                "allowed_origins": ["https://inspector.example"]
            })
            .to_string();
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = 'oauth' WHERE id = ?1",
                    params![&ws],
                )
                .unwrap();
            mcp_studio_storage::workspaces::set_cors(conn.conn(), &ws, &cors_json, now_ms())
                .unwrap();
            mcp_studio_storage::auth::set_workspace_auth_methods(
                conn.conn(),
                &ws,
                &[mcp_studio_storage::auth::AuthMethodConfig {
                    method: "oauth".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now_ms(),
                }],
                now_ms(),
            )
            .unwrap();
        }
        let app = mcp_router_for_workspace(ws, state.max_body).with_state(state);

        // 1. OPTIONS preflight for discovery, DCR, and token with allowed vs foreign origin
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/oauth/register",
            "/oauth/token",
        ] {
            let ok_opt = Request::builder()
                .method(Method::OPTIONS)
                .uri(path)
                .header("host", HOST)
                .header("origin", "https://inspector.example")
                .body(Body::empty())
                .unwrap();
            let res_ok = app.clone().oneshot(ok_opt).await.unwrap();
            assert_eq!(res_ok.status(), StatusCode::NO_CONTENT, "path={path}");
            assert_eq!(
                res_ok
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("https://inspector.example")
            );
            assert!(
                res_ok
                    .headers()
                    .contains_key("access-control-allow-methods")
            );

            let bad_opt = Request::builder()
                .method(Method::OPTIONS)
                .uri(path)
                .header("host", HOST)
                .header("origin", "https://evil.example")
                .body(Body::empty())
                .unwrap();
            let res_bad = app.clone().oneshot(bad_opt).await.unwrap();
            assert_eq!(res_bad.status(), StatusCode::FORBIDDEN, "path={path}");
            assert!(
                !res_bad
                    .headers()
                    .contains_key("access-control-allow-origin")
            );
        }

        // 2. GET metadata & POST /oauth/register attach ACAO for allowed origin, deny foreign, allow no-origin
        let meta_ok = Request::builder()
            .method(Method::GET)
            .uri("/.well-known/oauth-authorization-server")
            .header("host", HOST)
            .header("origin", "https://inspector.example")
            .body(Body::empty())
            .unwrap();
        let res_meta_ok = app.clone().oneshot(meta_ok).await.unwrap();
        assert_eq!(res_meta_ok.status(), StatusCode::OK);
        assert_eq!(
            res_meta_ok
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://inspector.example")
        );

        let reg_payload = serde_json::json!({
            "client_name": "Inspector",
            "redirect_uris": ["https://inspector.example/callback"]
        })
        .to_string();
        let reg_foreign = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header("host", HOST)
            .header("origin", "https://evil.example")
            .header("content-type", "application/json")
            .body(Body::from(reg_payload.clone()))
            .unwrap();
        let res_reg_bad = app.clone().oneshot(reg_foreign).await.unwrap();
        assert_eq!(res_reg_bad.status(), StatusCode::FORBIDDEN);

        let reg_no_orig = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(reg_payload))
            .unwrap();
        let res_reg_ok = app.oneshot(reg_no_orig).await.unwrap();
        assert_eq!(res_reg_ok.status(), StatusCode::CREATED);
    }
}
