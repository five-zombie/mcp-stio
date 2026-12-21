//! Control Plane REST API for Standalone Transparent MCP Proxy Gateway (`#proxy-hub`, F25 / T-25.4).
//!
//! All endpoints require an authenticated dashboard session; all mutating endpoints enforce
//! `X-CSRF-Token`, redact secrets (never returning AEAD secret header values or tunnel tokens),
//! and record entries in `audit_log`.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::control::{ApiError, audit_conn_target, now_ms};
use crate::http::SharedState;
use crate::proxy_hub::ProxyHubActionError;
use mcp_studio_storage::proxy_hub::{self as repo, ProxyHubError, ProxyInstance};

mod auth;
mod lifecycle;
mod observability;
#[cfg(test)]
mod tests;
mod tunnel_cors;

pub use auth::{
    CreateProxyTokenReq, PutProxyAuthReq, PutProxyOAuthReq, proxy_auth_get, proxy_auth_put,
    proxy_oauth_client_delete, proxy_oauth_clients_list, proxy_oauth_delete, proxy_oauth_get,
    proxy_oauth_put, proxy_oauth_refresh_token_revoke, proxy_oauth_refresh_tokens_list,
    proxy_tokens_create, proxy_tokens_list, proxy_tokens_revoke, proxy_tokens_rotate,
};
pub use lifecycle::{
    CreateProxyReq, PatchProxyReq, RestartProxyReq, StartProxyReq, TestTargetReq, proxies_create,
    proxies_delete, proxies_get, proxies_list, proxies_patch, proxies_restart, proxies_start,
    proxies_stop, proxies_test_target,
};
pub use observability::{
    proxy_client_config, proxy_logs_list, proxy_requests_clear, proxy_requests_list,
};
pub use tunnel_cors::{
    PutProxyTunnelReq, proxy_cors_get, proxy_cors_put, proxy_tunnel_get, proxy_tunnel_put,
    proxy_tunnel_start, proxy_tunnel_stop, proxy_tunnel_verify,
};

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn err_resp(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "code": code,
                "message": message.into(),
            }
        })),
    )
        .into_response()
}

pub(super) fn parse_optional_json<T: DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, ApiError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_json", "invalid JSON body"))
}

pub(super) fn audit_proxy(
    state: &SharedState,
    conn: &rusqlite::Connection,
    user_id: i64,
    action: &str,
    proxy_id: &str,
    now: i64,
) {
    let uid = user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        conn,
        "user",
        Some(&uid),
        action,
        Some("proxy_instance"),
        Some(proxy_id),
        now,
    );
}

pub(super) fn map_repo_err(e: ProxyHubError) -> Response {
    match e {
        ProxyHubError::Invalid(msg) => {
            err_resp(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        ProxyHubError::NotFound => err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy instance not found",
        ),
        ProxyHubError::DuplicateSlug => err_resp(
            StatusCode::CONFLICT,
            "duplicate_slug",
            "proxy slug already exists",
        ),
        ProxyHubError::DuplicateHostname => err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "duplicate_hostname",
            "hostname is already used by another proxy or workspace",
        ),
        ProxyHubError::TokenNotFound => {
            err_resp(StatusCode::NOT_FOUND, "not_found", "proxy token not found")
        }
        ProxyHubError::TokenExpired => err_resp(
            StatusCode::UNAUTHORIZED,
            "token_expired",
            "proxy token expired",
        ),
        ProxyHubError::TokenRevoked => err_resp(
            StatusCode::UNAUTHORIZED,
            "token_revoked",
            "proxy token revoked",
        ),
        ProxyHubError::Db(d) => {
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db_error", d.to_string())
        }
    }
}

/// Load a proxy instance or distinguish `404 not_found` from `500` DB errors (AUD-T5-05).
pub(super) fn ensure_proxy(
    state: &SharedState,
    conn: &rusqlite::Connection,
    proxy_id: &str,
) -> Result<ProxyInstance, Response> {
    match repo::get_proxy(conn, proxy_id) {
        Ok(Some(px)) => Ok(px),
        Ok(None) => Err(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy instance not found",
        )),
        Err(e) => {
            state.control.logger.error(
                "failed to load proxy instance from database",
                &[
                    crate::logging::field("proxy_id", proxy_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            Err(map_repo_err(e))
        }
    }
}

pub(super) fn map_action_err(e: ProxyHubActionError) -> Response {
    let status = match e.code {
        "not_found" => StatusCode::NOT_FOUND,
        "port_in_use" => StatusCode::CONFLICT,
        "proxy_disabled"
        | "invalid_target_url"
        | "invalid_host"
        | "invalid_hostname"
        | "invalid_provider"
        | "insecure_config"
        | "public_requires_auth_or_confirm"
        | "secret_missing"
        | "tunnel_unavailable" => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err_resp(status, e.code, e.message)
}

pub(super) fn sync_proxy_cloudflare_status(
    state: &SharedState,
    px: &ProxyInstance,
    tun: &mut repo::ProxyTunnel,
    allows_public_tunnel: bool,
    listener_running: bool,
    now: i64,
) {
    if tun.provider != "cloudflare" || state.control.proxy_hub.is_tunnel_running(&px.id) {
        return;
    }
    let probe = state.control.tunnels.probe_cloudflared();
    if !(probe.service_running || probe.cli_running) {
        return;
    }

    let (synced_status, synced_err) = if !allows_public_tunnel {
        let msg = if px.mcp_mode == repo::MCP_MODE_COORDINATED {
            "Coordinated MCP mode requires Edge Auth (bearer/oauth) without public passthrough"
        } else {
            "public tunnel requires Edge Auth (bearer/oauth) or confirm_target_handles_auth = true when using passthrough"
        };
        ("degraded", Some(msg.to_string()))
    } else if listener_running {
        ("running", None)
    } else {
        (
            "degraded",
            Some("local proxy listener is not running".to_string()),
        )
    };

    if tun.runtime_status != synced_status || tun.last_error != synced_err {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = repo::update_tunnel_status(
            db.conn(),
            &px.id,
            synced_status,
            &tun.dns_status,
            synced_err.as_deref(),
            now,
        ) {
            state.control.logger.warn(
                "failed to sync proxy cloudflared tunnel status",
                &[
                    crate::logging::field("proxy_id", &px.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
        }
    }
    tun.runtime_status = synced_status.to_string();
    tun.last_error = synced_err;
}

pub(super) fn build_proxy_view(state: &SharedState, px: &ProxyInstance) -> Result<Value, Response> {
    let (
        runtime,
        mut tunnel,
        has_tunnel_token,
        auth_methods,
        oauth,
        secret_headers,
        allows_public_tunnel,
        has_dedicated_hostname,
    ) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let rt = repo::get_runtime(db.conn(), &px.id).map_err(map_repo_err)?;
        let tun = repo::get_tunnel(db.conn(), &px.id).map_err(map_repo_err)?;
        let has_tok = repo::has_tunnel_token(db.conn(), &px.id).map_err(map_repo_err)?;
        let methods = repo::list_auth_methods(db.conn(), &px.id).map_err(map_repo_err)?;
        let oauth = repo::get_oauth_config(db.conn(), &px.id).map_err(map_repo_err)?;
        let sec_hdrs = repo::list_secret_header_names(db.conn(), &px.id).map_err(map_repo_err)?;
        let allows_pub = repo::proxy_allows_public_tunnel(db.conn(), px).map_err(map_repo_err)?;
        let dedicated_host =
            repo::proxy_has_dedicated_hostname(db.conn(), &px.id).map_err(map_repo_err)?;
        (
            rt,
            tun,
            has_tok,
            methods,
            oauth,
            sec_hdrs,
            allows_pub,
            dedicated_host,
        )
    };

    let live_port = state.control.proxy_hub.actual_port(&px.id);
    let running = state.control.proxy_hub.is_running(&px.id);
    if let Some(ref mut tun) = tunnel {
        sync_proxy_cloudflare_status(state, px, tun, allows_public_tunnel, running, now_ms());
    }
    let tunnel_running = state.control.proxy_hub.is_tunnel_running(&px.id);
    let effective_port = live_port.or_else(|| px.preferred_port.map(|p| p as u16));
    let local_endpoint = effective_port.map(|p| {
        let host = crate::control::host_bracket(&px.host);
        format!("http://{host}:{p}")
    });
    let public_url = tunnel
        .as_ref()
        .filter(|t| t.provider != "none")
        .and_then(|t| t.hostname.as_deref())
        .filter(|h| !h.is_empty())
        .map(|h| format!("https://{h}"));
    let forwarded_headers: BTreeMap<String, String> =
        serde_json::from_str(&px.forwarded_headers_json).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "corrupt proxy forwarded_headers_json",
                &[
                    crate::logging::field("proxy_id", &px.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            err_resp(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "corrupt proxy forwarded_headers_json",
            )
        })?;
    let cors: Value = serde_json::from_str(&px.cors_json).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "corrupt proxy cors_json",
            &[
                crate::logging::field("proxy_id", &px.id),
                crate::logging::field("error", &e.to_string()),
            ],
        );
        err_resp(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "corrupt proxy cors_json",
        )
    })?;

    Ok(json!({
        "id": px.id,
        "slug": px.slug,
        "title": px.title,
        "description": px.description,
        "host": px.host,
        "preferred_port": px.preferred_port,
        "target_url": px.target_url,
        "transport": px.transport,
        "mcp_mode": px.mcp_mode,
        "timeout_ms": px.timeout_ms,
        "allow_localhost_target": px.allow_localhost_target,
        "forwarded_headers": forwarded_headers,
        "secret_headers": secret_headers,
        "confirm_target_handles_auth": px.confirm_target_handles_auth,
        "allows_public_tunnel": allows_public_tunnel,
        "has_dedicated_hostname": has_dedicated_hostname,
        "cors": cors,
        "enabled": px.enabled,
        "auto_start": px.auto_start,
        "created_at": px.created_at,
        "updated_at": px.updated_at,
        "runtime": {
            "status": if running { "running" } else { runtime.as_ref().map(|r| r.status.as_str()).unwrap_or("stopped") },
            "running": running,
            "actual_port": live_port.or_else(|| runtime.as_ref().and_then(|r| r.actual_port.map(|p| p as u16))),
            "started_at": runtime.as_ref().and_then(|r| r.started_at),
            "last_error": runtime.as_ref().and_then(|r| r.last_error.clone()),
            "updated_at": runtime.as_ref().map(|r| r.updated_at).unwrap_or(px.updated_at),
        },
        "tunnel": {
            "provider": tunnel.as_ref().map(|t| t.provider.as_str()).unwrap_or("none"),
            "hostname": tunnel.as_ref().and_then(|t| t.hostname.clone()),
            "tunnel_id": tunnel.as_ref().and_then(|t| t.tunnel_id.clone()),
            "runtime_status": if tunnel_running { "running" } else { tunnel.as_ref().map(|t| t.runtime_status.as_str()).unwrap_or("stopped") },
            "dns_status": tunnel.as_ref().map(|t| t.dns_status.as_str()).unwrap_or("unknown"),
            "last_error": tunnel.as_ref().and_then(|t| t.last_error.clone()),
            "has_token": has_tunnel_token,
            "public_url": public_url,
        },
        "auth_methods": auth_methods,
        "oauth": oauth,
        "endpoints": {
            "local": local_endpoint,
            "public": public_url,
        },
    }))
}

// ---------------------------------------------------------------- CRUD
