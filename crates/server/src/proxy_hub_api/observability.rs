//! Proxy request traces, logs, and client configuration snippet endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::control::{ApiError, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::proxy_hub;
use mcp_studio_storage::proxy_hub as repo;

use super::{ensure_proxy, map_repo_err};

// ---------------------------------------------------------------- Request Traces & Logs

pub async fn proxy_requests_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
    }
    let traces = state
        .control
        .request_traces
        .recent(&proxy_hub::trace_key(&id));
    Ok((StatusCode::OK, Json(json!({ "requests": traces }))).into_response())
}

pub async fn proxy_requests_clear(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, sess) = session_from(&state, &headers, now_ms())?;
    require_csrf(&headers, &sess)?;
    state
        .control
        .request_traces
        .clear(&proxy_hub::trace_key(&id));
    Ok((StatusCode::OK, Json(json!({ "cleared": true }))).into_response())
}

/// `GET /api/v1/proxies/{id}/client-config` — metadata for the One-Click MCP Client Onboarding drawer.
/// Never loads or returns stored plaintext API tokens or secrets.
pub async fn proxy_client_config(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let (px, rt_port, tunnel, auth_methods, oauth_cfg, active_token_count) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = match ensure_proxy(&state, db.conn(), &id) {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
        let rt_p = match repo::get_runtime(db.conn(), &px.id) {
            Ok(rt) => rt.and_then(|r| r.actual_port),
            Err(e) => return Ok(map_repo_err(e)),
        };
        let tun = match repo::get_tunnel(db.conn(), &px.id) {
            Ok(t) => t,
            Err(e) => return Ok(map_repo_err(e)),
        };
        let methods = match repo::list_auth_methods(db.conn(), &px.id) {
            Ok(m) => m,
            Err(e) => return Ok(map_repo_err(e)),
        };
        let oauth = match repo::get_oauth_config(db.conn(), &px.id) {
            Ok(o) => o,
            Err(e) => return Ok(map_repo_err(e)),
        };
        let tok_count = match repo::list_tokens(db.conn(), &px.id) {
            Ok(t) => t,
            Err(e) => return Ok(map_repo_err(e)),
        }
        .into_iter()
        .filter(|t| t.revoked_at.is_none())
        .count();
        (px, rt_p, tun, methods, oauth, tok_count)
    };

    let live_port = state.control.proxy_hub.actual_port(&px.id);
    let listener_running = state.control.proxy_hub.is_running(&px.id);
    let effective_port = live_port.map(i64::from).or(rt_port).or(px.preferred_port);
    let host_disp = crate::control::host_bracket(&px.host);
    let local_base = match effective_port {
        Some(p) => format!("http://{host_disp}:{p}"),
        None => format!("http://{host_disp}"),
    };

    let public_base = tunnel
        .as_ref()
        .filter(|t| t.provider != "none")
        .and_then(|t| t.hostname.as_deref())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(|h| format!("https://{h}"));
    let public_obj = public_base.as_ref().map(|primary| {
        json!({
            "base_url": primary,
            "streamable_url": format!("{primary}/mcp"),
            "sse_url": format!("{primary}/sse"),
            "all_base_urls": [primary],
        })
    });

    let enabled_names: Vec<&str> = auth_methods
        .iter()
        .filter(|m| m.enabled)
        .map(|m| m.method.as_str())
        .collect();
    let summary_mode = if enabled_names.is_empty() {
        "passthrough".to_string()
    } else {
        enabled_names.join("+")
    };

    let oauth_info = if auth_methods
        .iter()
        .any(|m| m.enabled && m.method == "oauth")
    {
        let resolved_issuer = oauth_cfg
            .as_ref()
            .map(|c| c.issuer.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| public_base.clone());
        resolved_issuer.map(|issuer| {
            json!({
                "issuer": issuer,
                "authorization_server_metadata": format!("{issuer}/.well-known/oauth-authorization-server"),
                "protected_resource_metadata": format!("{issuer}/.well-known/oauth-protected-resource"),
                "client_id": oauth_cfg.as_ref().and_then(|c| c.client_id.clone()),
                "scopes": [],
            })
        })
    } else {
        None
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "target_type": "proxy",
                "id": px.id,
                "slug": px.slug,
                "title": px.title,
                "listener_running": listener_running,
                "effective_port": effective_port,
                "local": {
                    "base_url": local_base,
                    "streamable_url": format!("{local_base}/mcp"),
                    "sse_url": format!("{local_base}/sse"),
                },
                "public": public_obj,
                "auth": {
                    "summary_mode": summary_mode,
                    "methods": auth_methods,
                    "active_token_count": active_token_count,
                    "token_placeholder": "<PASTE_YOUR_MCS_TOKEN>",
                    "oauth": oauth_info,
                },
                "transports": {
                    "streamable": {
                        "transport": "streamable-http",
                        "path": "/mcp",
                        "headers": {
                            "Accept": "application/json, text/event-stream"
                        }
                    },
                    "sse": {
                        "transport": "sse",
                        "path": "/sse",
                        "headers": {
                            "Accept": "text/event-stream"
                        }
                    }
                }
            }
        })),
    )
        .into_response())
}

pub async fn proxy_logs_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        match ensure_proxy(&state, db.conn(), &id) {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        }
    };
    let traces = state
        .control
        .request_traces
        .recent(&proxy_hub::trace_key(&id));
    Ok((
        StatusCode::OK,
        Json(json!({
            "proxy_id": px.id,
            "slug": px.slug,
            "requests": traces,
        })),
    )
        .into_response())
}
