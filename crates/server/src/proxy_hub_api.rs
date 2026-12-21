//! Control Plane REST API for Standalone Transparent MCP Proxy Gateway (`#proxy-hub`, F25 / T-25.4).
//!
//! All endpoints require an authenticated dashboard session; all mutating endpoints enforce
//! `X-CSRF-Token`, redact secrets (never returning AEAD secret header values or tunnel tokens),
//! and record entries in `audit_log`.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::proxy_hub::{self, ProxyHubActionError, ProxyRestartOptions};
use mcp_studio_core::cors::CorsConfig;
use mcp_studio_storage::proxy_hub::{
    self as repo, NewProxyInstance, ProxyAuthMethod, ProxyHubError, ProxyInstance,
    ProxyInstancePatch, ProxyOAuthConfig,
};

fn err_resp(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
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

fn parse_optional_json<T: DeserializeOwned + Default>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_json", "invalid JSON body"))
}

fn audit_proxy(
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

fn map_repo_err(e: ProxyHubError) -> Response {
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
fn ensure_proxy(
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

fn map_action_err(e: ProxyHubActionError) -> Response {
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

fn sync_proxy_cloudflare_status(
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

fn build_proxy_view(state: &SharedState, px: &ProxyInstance) -> Result<Value, Response> {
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

pub async fn proxies_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let list = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::list_proxies(db.conn())
    };
    let proxies = match list {
        Ok(p) => p,
        Err(e) => return Ok(map_repo_err(e)),
    };
    let mut items: Vec<Value> = Vec::with_capacity(proxies.len());
    for p in &proxies {
        match build_proxy_view(&state, p) {
            Ok(v) => items.push(v),
            Err(resp) => return Ok(resp),
        }
    }
    let active_count = state.control.proxy_hub.list_active().len();
    Ok((
        StatusCode::OK,
        Json(json!({
            "proxies": items,
            "active_count": active_count,
        })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct CreateProxyReq {
    pub title: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub preferred_port: Option<u16>,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub mcp_mode: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<i64>,
    #[serde(default)]
    pub allow_localhost_target: Option<bool>,
    #[serde(default)]
    pub auto_start: Option<bool>,
}

pub async fn proxies_create(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateProxyReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let requested_mcp_mode = match body.mcp_mode.as_deref() {
        Some(raw) => match repo::normalize_mcp_mode(raw) {
            Ok(m) => Some(m),
            Err(e) => return Ok(map_repo_err(e)),
        },
        None => None,
    };
    let host_val = body
        .host
        .unwrap_or_else(|| mcp_studio_core::DEFAULT_BIND_HOST.to_string());
    if requested_mcp_mode.as_deref() == Some(repo::MCP_MODE_COORDINATED)
        && !mcp_studio_storage::workspaces::is_loopback_host(&host_val)
    {
        return Ok(err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "Coordinated MCP mode requires Edge Auth (bearer/oauth) for non-loopback hosts; create on loopback first and enable Edge Auth",
        ));
    }

    let created = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let res = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: body.slug,
                title: body.title,
                description: body.description.unwrap_or_default(),
                host: host_val,
                preferred_port: body.preferred_port,
                target_url: body.target_url.unwrap_or_default(),
                transport: body.transport.unwrap_or_else(|| "streamable".to_string()),
                timeout_ms: body.timeout_ms.unwrap_or(repo::DEFAULT_TIMEOUT_MS),
                allow_localhost_target: body.allow_localhost_target.unwrap_or(true),
                auto_start: body.auto_start.unwrap_or(false),
            },
            now,
        )
        .and_then(|px| {
            if let Some(ref mode) = requested_mcp_mode
                && mode != repo::MCP_MODE_TRANSPARENT
            {
                repo::update_proxy(
                    db.conn(),
                    &px.id,
                    &ProxyInstancePatch {
                        mcp_mode: Some(mode.clone()),
                        ..Default::default()
                    },
                    now,
                )
            } else {
                Ok(px)
            }
        });
        if let Ok(ref px) = res {
            audit_proxy(&state, db.conn(), sess.user_id, "proxy.create", &px.id, now);
        }
        res
    };

    match created {
        Ok(px) => match build_proxy_view(&state, &px) {
            Ok(view) => Ok((StatusCode::CREATED, Json(json!({ "proxy": view }))).into_response()),
            Err(resp) => Ok(resp),
        },
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxies_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &id)
    };
    match px {
        Ok(Some(p)) => match build_proxy_view(&state, &p) {
            Ok(view) => Ok((StatusCode::OK, Json(json!({ "proxy": view }))).into_response()),
            Err(resp) => Ok(resp),
        },
        Ok(None) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy instance not found",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct PatchProxyReq {
    pub title: Option<String>,
    pub description: Option<String>,
    pub host: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_opt_u16")]
    pub preferred_port: Option<Option<u16>>,
    pub target_url: Option<String>,
    pub transport: Option<String>,
    pub mcp_mode: Option<String>,
    pub timeout_ms: Option<i64>,
    pub allow_localhost_target: Option<bool>,
    pub forwarded_headers: Option<BTreeMap<String, String>>,
    pub set_secret_headers: Option<BTreeMap<String, String>>,
    pub delete_secret_headers: Option<Vec<String>>,
    pub confirm_target_handles_auth: Option<bool>,
    pub cors: Option<Value>,
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
}

fn deserialize_opt_opt_u16<'de, D>(de: D) -> Result<Option<Option<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<u16>::deserialize(de)?))
}

pub async fn proxies_patch(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchProxyReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let forwarded_headers_json = match body.forwarded_headers {
        Some(map) => match serde_json::to_string(&map) {
            Ok(s) => Some(s),
            Err(e) => {
                return Ok(err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    e.to_string(),
                ));
            }
        },
        None => None,
    };
    let cors_json = match body.cors {
        Some(v) => {
            let s = v.to_string();
            serde_json::from_str::<CorsConfig>(&s).map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "invalid CORS configuration",
                )
            })?;
            Some(s)
        }
        None => None,
    };

    let normalized_mcp_mode = match body.mcp_mode.as_deref() {
        Some(raw) => match repo::normalize_mcp_mode(raw) {
            Ok(m) => Some(m),
            Err(e) => return Ok(map_repo_err(e)),
        },
        None => None,
    };

    let patch = ProxyInstancePatch {
        title: body.title,
        description: body.description,
        host: body.host,
        preferred_port: body.preferred_port,
        target_url: body.target_url,
        transport: body.transport,
        mcp_mode: normalized_mcp_mode,
        timeout_ms: body.timeout_ms,
        allow_localhost_target: body.allow_localhost_target,
        forwarded_headers_json,
        confirm_target_handles_auth: body.confirm_target_handles_auth,
        cors_json,
        enabled: body.enabled,
        auto_start: body.auto_start,
    };

    let updated = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let cur = match ensure_proxy(&state, db.conn(), &id) {
            Ok(px) => px,
            Err(resp) => return Ok(resp),
        };
        let next_mode = patch.mcp_mode.as_deref().unwrap_or(&cur.mcp_mode);
        let next_host = patch
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.host);
        let next_confirm = patch
            .confirm_target_handles_auth
            .unwrap_or(cur.confirm_target_handles_auth);
        let has_public_tunnel = match repo::get_tunnel(db.conn(), &id) {
            Ok(tun) => tun.is_some_and(|t| t.provider != "none"),
            Err(e) => return Ok(map_repo_err(e)),
        };
        let has_public_exposure =
            !mcp_studio_storage::workspaces::is_loopback_host(next_host) || has_public_tunnel;
        if next_mode == repo::MCP_MODE_COORDINATED && has_public_exposure {
            let methods = match repo::list_auth_methods(db.conn(), &id) {
                Ok(m) => m,
                Err(e) => return Ok(map_repo_err(e)),
            };
            if !repo::proxy_methods_allow_public_exposure(next_mode, next_confirm, &methods) {
                return Ok(err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "Coordinated MCP mode does not allow public passthrough; enable Edge Auth (bearer or oauth) and disable public passthrough first",
                ));
            }
        }
        let res = repo::update_proxy(db.conn(), &id, &patch, now);
        if let Ok(ref px) = res {
            if let Some(ref sec_map) = body.set_secret_headers {
                for (k, v) in sec_map {
                    if let Err(e) = repo::put_secret_header(
                        db.conn(),
                        &state.runtime.master_key.key,
                        state.runtime.master_key.version,
                        &px.id,
                        k,
                        v,
                        now,
                    ) {
                        return Ok(map_repo_err(e));
                    }
                }
            }
            if let Some(ref del_list) = body.delete_secret_headers {
                for name in del_list {
                    if let Err(e) = repo::delete_secret_header(db.conn(), &px.id, name) {
                        return Ok(map_repo_err(e));
                    }
                }
            }
            audit_proxy(&state, db.conn(), sess.user_id, "proxy.update", &px.id, now);
        }
        res
    };

    match updated {
        Ok(px) => match build_proxy_view(&state, &px) {
            Ok(view) => Ok((StatusCode::OK, Json(json!({ "proxy": view }))).into_response()),
            Err(resp) => Ok(resp),
        },
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxies_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    state.control.proxy_hub.stop(&state, &id, now);
    {
        let st_bg = state.clone();
        let pid = id.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            st_bg.control.proxy_hub.stop_tunnel(&st_bg, &pid, now);
        })
        .await
        {
            state.control.logger.warn(
                "stop_tunnel blocking task failed during proxy delete",
                &[
                    crate::logging::field("proxy_id", &id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
        }
    }
    state
        .control
        .request_traces
        .clear(&proxy_hub::trace_key(&id));

    // Snapshot remote Cloudflare config & secrets BEFORE local delete removes them.
    let cf_cleanup_spec = crate::cloudflare_api::prepare_proxy_cloudflare_cleanup(&state, &id);

    let deleted = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let res = repo::delete_proxy(db.conn(), &id);
        if matches!(res, Ok(true)) {
            audit_proxy(&state, db.conn(), sess.user_id, "proxy.delete", &id, now);
        }
        res
    };

    match deleted {
        Ok(true) => {
            let cloudflare_cleanup = match cf_cleanup_spec {
                Some(spec) => Some(
                    crate::cloudflare_api::run_proxy_cloudflare_cleanup(&state, &id, spec).await,
                ),
                None => None,
            };
            Ok((
                StatusCode::OK,
                Json(json!({
                    "deleted": true,
                    "id": id,
                    "cloudflare_cleanup": cloudflare_cleanup,
                })),
            )
                .into_response())
        }
        Ok(false) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy instance not found",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

// ---------------------------------------------------------------- Lifecycle & Target Probe

#[derive(Debug, Deserialize)]
pub struct StartProxyReq {
    #[serde(default = "default_true")]
    pub port_fallback: bool,
}

impl Default for StartProxyReq {
    fn default() -> Self {
        Self {
            port_fallback: true,
        }
    }
}

fn default_true() -> bool {
    true
}

pub async fn proxies_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let req: StartProxyReq = parse_optional_json(&body)?;

    match state
        .control
        .proxy_hub
        .start(&state, &id, req.port_fallback, now)
        .await
    {
        Ok(outcome) => {
            {
                let db = mcp_studio_core::lock(&state.runtime.db);
                audit_proxy(&state, db.conn(), sess.user_id, "proxy.start", &id, now);
            }
            let px = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                match ensure_proxy(&state, db.conn(), &id) {
                    Ok(p) => Some(p),
                    Err(resp) => return Ok(resp),
                }
            };
            let proxy_view = match px.as_ref() {
                Some(p) => match build_proxy_view(&state, p) {
                    Ok(v) => Some(v),
                    Err(resp) => return Ok(resp),
                },
                None => None,
            };
            Ok((
                StatusCode::OK,
                Json(json!({
                    "started": outcome,
                    "proxy": proxy_view,
                })),
            )
                .into_response())
        }
        Err(e) => Ok(map_action_err(e)),
    }
}

pub async fn proxies_stop(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
    }
    let was_running = state.control.proxy_hub.stop(&state, &id, now);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        audit_proxy(&state, db.conn(), sess.user_id, "proxy.stop", &id, now);
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "stopped": true, "was_running": was_running })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct RestartProxyReq {
    #[serde(default = "default_true")]
    pub port_fallback: bool,
    #[serde(default)]
    pub keep_port: bool,
    #[serde(default)]
    pub force_new_port: bool,
}

impl Default for RestartProxyReq {
    fn default() -> Self {
        Self {
            port_fallback: true,
            keep_port: false,
            force_new_port: false,
        }
    }
}

pub async fn proxies_restart(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let req: RestartProxyReq = parse_optional_json(&body)?;
    let opts = ProxyRestartOptions {
        port_fallback: req.port_fallback,
        keep_port: req.keep_port,
        force_new_port: req.force_new_port,
    };

    match state
        .control
        .proxy_hub
        .restart(&state, &id, opts, now)
        .await
    {
        Ok(outcome) => {
            {
                let db = mcp_studio_core::lock(&state.runtime.db);
                audit_proxy(&state, db.conn(), sess.user_id, "proxy.restart", &id, now);
            }
            let px = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                match ensure_proxy(&state, db.conn(), &id) {
                    Ok(p) => Some(p),
                    Err(resp) => return Ok(resp),
                }
            };
            let proxy_view = match px.as_ref() {
                Some(p) => match build_proxy_view(&state, p) {
                    Ok(v) => Some(v),
                    Err(resp) => return Ok(resp),
                },
                None => None,
            };
            Ok((
                StatusCode::OK,
                Json(json!({
                    "restarted": outcome,
                    "proxy": proxy_view,
                })),
            )
                .into_response())
        }
        Err(e) => Ok(map_action_err(e)),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct TestTargetReq {
    #[serde(default)]
    pub path: Option<String>,
}

pub async fn proxies_test_target(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (_, sess) = session_from(&state, &headers, now_ms())?;
    require_csrf(&headers, &sess)?;
    let req: TestTargetReq = parse_optional_json(&body)?;
    match proxy_hub::test_target(&state, &id, req.path.as_deref()).await {
        Ok(res) => Ok((StatusCode::OK, Json(json!({ "result": res }))).into_response()),
        Err(e) => Ok(map_action_err(e)),
    }
}

// ---------------------------------------------------------------- Tunnel & CORS

pub async fn proxy_tunnel_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let data = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::get_proxy(db.conn(), &id);
        match px {
            Ok(Some(p)) => {
                let tun = match repo::get_tunnel(db.conn(), &id) {
                    Ok(t) => t,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let has_tok = match repo::has_tunnel_token(db.conn(), &id) {
                    Ok(v) => v,
                    Err(e) => {
                        state
                            .runtime
                            .metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        state.control.logger.warn(
                            "failed to check proxy tunnel token presence",
                            &[
                                crate::logging::field("proxy_id", &id),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                        return Ok(map_repo_err(e));
                    }
                };
                let allows_pub = match repo::proxy_allows_public_tunnel(db.conn(), &p) {
                    Ok(v) => v,
                    Err(e) => {
                        state
                            .runtime
                            .metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        state.control.logger.warn(
                            "failed to evaluate proxy public tunnel policy",
                            &[
                                crate::logging::field("proxy_id", &id),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                        return Ok(map_repo_err(e));
                    }
                };
                Ok((p, tun, has_tok, allows_pub))
            }
            Ok(None) => Err(ProxyHubError::NotFound),
            Err(e) => Err(e),
        }
    };
    match data {
        Ok((px, mut tun, has_token, allows_public_tunnel)) => {
            let listener_running = state.control.proxy_hub.is_running(&id);
            if let Some(t) = tun.take() {
                let st_bg = state.clone();
                let px_bg = px.clone();
                let synced = tokio::task::spawn_blocking(move || {
                    let mut t_mut = t;
                    sync_proxy_cloudflare_status(
                        &st_bg,
                        &px_bg,
                        &mut t_mut,
                        allows_public_tunnel,
                        listener_running,
                        now,
                    );
                    t_mut
                })
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to check local cloudflared status",
                    )
                })?;
                tun = Some(synced);
            }
            let running = state.control.proxy_hub.is_tunnel_running(&id)
                || tun.as_ref().is_some_and(|t| {
                    t.runtime_status == "running" || t.runtime_status == "degraded"
                });
            Ok((
                StatusCode::OK,
                Json(json!({
                    "tunnel": tun,
                    "has_token": has_token,
                    "confirm_target_handles_auth": px.confirm_target_handles_auth,
                    "allows_public_tunnel": allows_public_tunnel,
                    "running": running,
                })),
            )
                .into_response())
        }
        Err(e) => Ok(map_repo_err(e)),
    }
}

#[derive(Debug, Deserialize)]
pub struct PutProxyTunnelReq {
    pub provider: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub tunnel_token: Option<String>,
    #[serde(default)]
    pub clear_tunnel_token: bool,
    #[serde(default)]
    pub confirm_target_handles_auth: Option<bool>,
}

pub async fn proxy_tunnel_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PutProxyTunnelReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let norm_provider = body.provider.trim().to_ascii_lowercase();
    let prev_provider = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        match repo::get_tunnel(db.conn(), &id) {
            Ok(tun) => tun.map(|t| t.provider),
            Err(e) => return Ok(map_repo_err(e)),
        }
    };
    if prev_provider.as_deref() != Some(norm_provider.as_str()) && norm_provider != "cloudflare" {
        let st_bg = state.clone();
        let pid = id.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            st_bg.control.proxy_hub.stop_tunnel(&st_bg, &pid, now);
        })
        .await
        {
            state.control.logger.warn(
                "stop_tunnel blocking task failed during proxy tunnel update",
                &[
                    crate::logging::field("proxy_id", &id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
        }
    }

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        if let Some(confirm) = body.confirm_target_handles_auth
            && let Err(e) = repo::update_proxy(
                db.conn(),
                &id,
                &ProxyInstancePatch {
                    confirm_target_handles_auth: Some(confirm),
                    ..Default::default()
                },
                now,
            )
        {
            return Ok(map_repo_err(e));
        }
        let tun = repo::upsert_tunnel(
            db.conn(),
            &id,
            &body.provider,
            body.hostname.as_deref(),
            body.tunnel_id.as_deref(),
            now,
        );
        if let Ok(ref saved_tun) = tun {
            let provider_changed = prev_provider.as_deref() != Some(saved_tun.provider.as_str());
            if (provider_changed || saved_tun.provider == "none")
                && let Err(e) =
                    repo::update_tunnel_status(db.conn(), &id, "stopped", "unknown", None, now)
            {
                state.control.logger.warn(
                    "failed to reset proxy tunnel status",
                    &[
                        crate::logging::field("proxy_id", &id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
            }
            if body.clear_tunnel_token
                && let Err(e) = repo::delete_tunnel_token(db.conn(), &id)
            {
                state.control.logger.error(
                    "failed to clear proxy tunnel token",
                    &[
                        crate::logging::field("proxy_id", &id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
            } else if let Some(ref tok) = body.tunnel_token
                && !tok.trim().is_empty()
                && let Err(e) = repo::put_tunnel_token(
                    db.conn(),
                    &state.runtime.master_key.key,
                    state.runtime.master_key.version,
                    &id,
                    tok.trim(),
                    now,
                )
            {
                return Ok(map_repo_err(e));
            }
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.tunnel.update",
                &id,
                now,
            );
        }
        tun
    };

    match res {
        Ok(t) => {
            let has_host = t.hostname.as_deref().is_some_and(|h| !h.trim().is_empty());
            let cf_synced = if t.provider == "cloudflare" {
                let db = mcp_studio_core::lock(&state.runtime.db);
                match mcp_studio_storage::tunnels::get_cf_remote_config(
                    db.conn(),
                    mcp_studio_storage::tunnels::CF_REMOTE_OWNER_PROXY,
                    &id,
                ) {
                    Ok(cfg) => cfg.is_some_and(|c| c.last_sync_status == "synced"),
                    Err(e) => {
                        return Ok(err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            format!("failed to read Cloudflare remote config: {e}"),
                        ));
                    }
                }
            } else {
                true
            };
            let verify_outcome = if t.provider != "none" && has_host && cf_synced {
                let st_bg = state.clone();
                let pid = id.clone();
                tokio::task::spawn_blocking(move || {
                    st_bg.control.proxy_hub.verify_tunnel(&st_bg, &pid, now)
                })
                .await
                .ok()
                .and_then(Result::ok)
            } else {
                None
            };
            let (final_tun, has_token) = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                let latest = match repo::get_tunnel(db.conn(), &id) {
                    Ok(Some(row)) => row,
                    Ok(None) => t,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let has_tok = repo::has_tunnel_token(db.conn(), &id).unwrap_or(false);
                (latest, has_tok)
            };
            Ok((
                StatusCode::OK,
                Json(json!({
                    "tunnel": final_tun,
                    "has_token": has_token,
                    "verify": verify_outcome,
                })),
            )
                .into_response())
        }
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_tunnel_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let start_res = {
        let st_bg = state.clone();
        let pid = id.clone();
        tokio::task::spawn_blocking(move || st_bg.control.proxy_hub.start_tunnel(&st_bg, &pid, now))
            .await
            .map_err(|e| {
                state.control.logger.error(
                    "start_tunnel blocking task failed",
                    &[
                        crate::logging::field("proxy_id", &id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to run tunnel start task",
                )
            })?
    };
    match start_res {
        Ok(outcome) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.tunnel.start",
                &id,
                now,
            );
            Ok((StatusCode::OK, Json(json!({ "tunnel": outcome }))).into_response())
        }
        Err(e) => Ok(map_action_err(e)),
    }
}

pub async fn proxy_tunnel_stop(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let was_running = {
        let st_bg = state.clone();
        let pid = id.clone();
        tokio::task::spawn_blocking(move || st_bg.control.proxy_hub.stop_tunnel(&st_bg, &pid, now))
            .await
            .map_err(|e| {
                state.control.logger.error(
                    "stop_tunnel blocking task failed",
                    &[
                        crate::logging::field("proxy_id", &id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to run tunnel stop task",
                )
            })?
    };
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        audit_proxy(
            &state,
            db.conn(),
            sess.user_id,
            "proxy.tunnel.stop",
            &id,
            now,
        );
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "stopped": true, "was_running": was_running })),
    )
        .into_response())
}

pub async fn proxy_tunnel_verify(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let st = state.clone();
    let pid = id.clone();
    let res =
        tokio::task::spawn_blocking(move || st.control.proxy_hub.verify_tunnel(&st, &pid, now))
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "verify task failed",
                )
            })?;

    match res {
        Ok(outcome) => Ok((StatusCode::OK, Json(json!({ "verify": outcome }))).into_response()),
        Err(e) => Ok(map_action_err(e)),
    }
}

pub async fn proxy_cors_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &id)
    };
    match px {
        Ok(Some(p)) => {
            let cors: Value = serde_json::from_str(&p.cors_json).map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "corrupt proxy cors_json",
                    &[
                        crate::logging::field("proxy_id", &p.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "corrupt proxy cors_json",
                )
            })?;
            Ok((StatusCode::OK, Json(json!({ "cors": cors }))).into_response())
        }
        Ok(None) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy instance not found",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_cors_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let cors_str = body.to_string();
    serde_json::from_str::<CorsConfig>(&cors_str).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid CORS configuration",
        )
    })?;

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let r = repo::update_proxy(
            db.conn(),
            &id,
            &ProxyInstancePatch {
                cors_json: Some(cors_str),
                ..Default::default()
            },
            now,
        );
        if r.is_ok() {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.cors.update",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(p) => {
            let cors: Value = serde_json::from_str(&p.cors_json).map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "corrupt proxy cors_json",
                    &[
                        crate::logging::field("proxy_id", &p.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "corrupt proxy cors_json",
                )
            })?;
            Ok((StatusCode::OK, Json(json!({ "cors": cors }))).into_response())
        }
        Err(e) => Ok(map_repo_err(e)),
    }
}

// ---------------------------------------------------------------- Auth, Tokens & OAuth

pub async fn proxy_auth_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let data = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        match repo::get_proxy(db.conn(), &id) {
            Ok(Some(px)) => {
                let methods = match repo::list_auth_methods(db.conn(), &id) {
                    Ok(m) => m,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let oauth = match repo::get_oauth_config(db.conn(), &id) {
                    Ok(o) => o,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let tokens = match repo::list_tokens(db.conn(), &id) {
                    Ok(t) => t,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let allows_pub = match repo::proxy_allows_public_tunnel(db.conn(), &px) {
                    Ok(a) => a,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let dedicated_host = match repo::proxy_has_dedicated_hostname(db.conn(), &id) {
                    Ok(d) => d,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                Ok((px, methods, oauth, tokens, allows_pub, dedicated_host))
            }
            Ok(None) => Err(ProxyHubError::NotFound),
            Err(e) => Err(e),
        }
    };
    match data {
        Ok((px, methods, oauth, tokens, allows_public_tunnel, has_dedicated_hostname)) => Ok((
            StatusCode::OK,
            Json(json!({
                "methods": methods,
                "oauth": oauth,
                "tokens": tokens,
                "confirm_target_handles_auth": px.confirm_target_handles_auth,
                "allows_public_tunnel": allows_public_tunnel,
                "has_dedicated_hostname": has_dedicated_hostname,
            })),
        )
            .into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

#[derive(Debug, Deserialize)]
pub struct PutProxyAuthReq {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub applies_to: Option<String>,
    #[serde(default)]
    pub methods: Option<Vec<ProxyAuthMethod>>,
    #[serde(default)]
    pub confirm_target_handles_auth: Option<bool>,
}

pub async fn proxy_auth_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PutProxyAuthReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let desired_methods: Vec<ProxyAuthMethod> = if let Some(list) = body.methods {
        list
    } else if let Some(raw_mode) = body.mode {
        let mode = raw_mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "passthrough" | "bearer" | "oauth") {
            return Ok(err_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "auth mode must be passthrough, bearer, or oauth",
            ));
        }
        let applies_to = body
            .applies_to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "all".to_string());
        vec![ProxyAuthMethod {
            method: mode,
            applies_to,
            enabled: true,
            updated_at: now,
        }]
    } else {
        return Ok(err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "mode or methods is required",
        ));
    };

    let requires_oauth = desired_methods
        .iter()
        .any(|m| m.enabled && m.method.trim().eq_ignore_ascii_case("oauth"));

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = match ensure_proxy(&state, db.conn(), &id) {
            Ok(px) => px,
            Err(resp) => return Ok(resp),
        };
        if requires_oauth && !repo::proxy_has_dedicated_hostname(db.conn(), &id).unwrap_or(false) {
            return Ok(err_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "OAuth 2.1 requires a dedicated public hostname configured on this proxy",
            ));
        }
        let has_public_tunnel = match repo::get_tunnel(db.conn(), &id) {
            Ok(tun) => tun.is_some_and(|t| t.provider != "none"),
            Err(e) => return Ok(map_repo_err(e)),
        };
        let has_public_exposure =
            !mcp_studio_storage::workspaces::is_loopback_host(&px.host) || has_public_tunnel;
        let next_confirm = body
            .confirm_target_handles_auth
            .unwrap_or(px.confirm_target_handles_auth);
        if px.mcp_mode == repo::MCP_MODE_COORDINATED
            && has_public_exposure
            && !repo::proxy_methods_allow_public_exposure(
                &px.mcp_mode,
                next_confirm,
                &desired_methods,
            )
        {
            return Ok(err_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "Coordinated MCP mode cannot expose passthrough publicly; keep Edge Auth (bearer or oauth) enabled and disable public passthrough",
            ));
        }
        let mres = repo::set_auth_methods(db.conn(), &id, &desired_methods, now);
        if mres.is_ok() {
            let missing_oauth_cfg = if requires_oauth {
                match repo::get_oauth_config(db.conn(), &id) {
                    Ok(cfg) => cfg.is_none(),
                    Err(e) => return Ok(map_repo_err(e)),
                }
            } else {
                false
            };
            if missing_oauth_cfg
                && let Ok(Some(tun)) = repo::get_tunnel(db.conn(), &id)
                && let Some(h) = tun
                    .hostname
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let auto_cfg = ProxyOAuthConfig {
                    proxy_id: id.clone(),
                    issuer: format!("https://{h}"),
                    client_id: None,
                    scopes: Vec::new(),
                    audience: None,
                    resource: None,
                    pkce_required: true,
                    jwks_cache_ttl_ms: 600_000,
                    access_token_ttl_secs: None,
                    updated_at: now,
                };
                if let Err(e) = repo::upsert_oauth_config(db.conn(), &auto_cfg, now) {
                    state.control.logger.error(
                        "failed to persist default OAuth config for proxy",
                        &[
                            crate::logging::field("proxy_id", &id),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                }
            }
            if let Some(confirm) = body.confirm_target_handles_auth
                && let Err(e) = repo::update_proxy(
                    db.conn(),
                    &id,
                    &ProxyInstancePatch {
                        confirm_target_handles_auth: Some(confirm),
                        ..Default::default()
                    },
                    now,
                )
            {
                return Ok(map_repo_err(e));
            }
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.auth.update",
                &id,
                now,
            );
        }
        mres
    };

    match res {
        Ok(methods) => {
            let bearer_enabled = methods.iter().any(|m| m.enabled && m.method == "bearer");
            let (confirm, allows_pub, dedicated_host, default_token) = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                let px = match repo::get_proxy(db.conn(), &id) {
                    Ok(p) => p,
                    Err(e) => {
                        state.control.logger.warn(
                            "failed to reload proxy instance after auth update",
                            &[
                                crate::logging::field("proxy_id", &id),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                        None
                    }
                };
                let c = px
                    .as_ref()
                    .map(|p| p.confirm_target_handles_auth)
                    .unwrap_or(false);
                let a = match px.as_ref() {
                    Some(p) => match repo::proxy_allows_public_tunnel(db.conn(), p) {
                        Ok(v) => v,
                        Err(e) => return Ok(map_repo_err(e)),
                    },
                    None => false,
                };
                let d = match repo::proxy_has_dedicated_hostname(db.conn(), &id) {
                    Ok(v) => v,
                    Err(e) => return Ok(map_repo_err(e)),
                };
                let has_active = if bearer_enabled {
                    match repo::has_active_token(db.conn(), &id, now) {
                        Ok(v) => v,
                        Err(e) => return Ok(map_repo_err(e)),
                    }
                } else {
                    true
                };
                let auto_tok = if bearer_enabled && !has_active {
                    match repo::create_token(db.conn(), &id, None, now, &state.runtime.token_pepper)
                    {
                        Ok(created) => {
                            audit_proxy(
                                &state,
                                db.conn(),
                                sess.user_id,
                                "proxy.token.auto_create",
                                &id,
                                now,
                            );
                            Some(json!({
                                "token": created.token,
                                "plaintext": created.plaintext,
                            }))
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                (c, a, d, auto_tok)
            };
            Ok((
                StatusCode::OK,
                Json(json!({
                    "methods": methods,
                    "confirm_target_handles_auth": confirm,
                    "allows_public_tunnel": allows_pub,
                    "has_dedicated_hostname": dedicated_host,
                    "default_token": default_token,
                })),
            )
                .into_response())
        }
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_tokens_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        repo::list_tokens(db.conn(), &id)
    };
    match res {
        Ok(tokens) => Ok((StatusCode::OK, Json(json!({ "tokens": tokens }))).into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct CreateProxyTokenReq {
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

pub async fn proxy_tokens_create(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let req: CreateProxyTokenReq = parse_optional_json(&body)?;
    // AUD-20: blank/omitted expiry defaults to 1 year (365 days), never permanent NULL.
    let expires_at = match req.expires_in_days {
        None => Some(now.saturating_add(
            mcp_studio_storage::auth::DEFAULT_TOKEN_EXPIRY_DAYS.saturating_mul(86_400_000),
        )),
        Some(d) if d <= 0 => {
            return Ok(err_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "expires_in_days must be > 0",
            ));
        }
        Some(d) => Some(now.saturating_add(d.saturating_mul(86_400_000))),
    };

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let r = repo::create_token_with_scopes(
            db.conn(),
            &id,
            expires_at,
            &req.scopes,
            now,
            &state.runtime.token_pepper,
        );
        if r.is_ok() {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.token.create",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(created) => Ok((
            StatusCode::CREATED,
            Json(json!({
                "token": created.token,
                "plaintext": created.plaintext,
            })),
        )
            .into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_tokens_revoke(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((id, token_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let r = repo::revoke_token(db.conn(), &id, &token_id, now);
        if matches!(r, Ok(true)) {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.token.revoke",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(true) => Ok((
            StatusCode::OK,
            Json(json!({ "revoked": true, "token_id": token_id })),
        )
            .into_response()),
        Ok(false) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "proxy token not found",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_tokens_rotate(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((id, token_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let r = repo::rotate_token(db.conn(), &id, &token_id, now, &state.runtime.token_pepper);
        if r.is_ok() {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.token.rotate",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(rotated) => Ok((
            StatusCode::OK,
            Json(json!({
                "token": rotated.token,
                "plaintext": rotated.plaintext,
            })),
        )
            .into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        repo::get_oauth_config(db.conn(), &id)
    };
    match res {
        Ok(oauth) => Ok((StatusCode::OK, Json(json!({ "oauth": oauth }))).into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

#[derive(Debug, Deserialize)]
pub struct PutProxyOAuthReq {
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default = "default_true")]
    pub pkce_required: bool,
    #[serde(default = "default_jwks_ttl")]
    pub jwks_cache_ttl_ms: i64,
    #[serde(default)]
    pub access_token_ttl_secs: Option<i64>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

fn default_jwks_ttl() -> i64 {
    600_000
}

pub async fn proxy_oauth_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PutProxyOAuthReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let issuer_val = {
        let trimmed = body.issuer.trim();
        if trimmed.is_empty() {
            proxy_hub::proxy_resource_base(&state, &id)
        } else {
            trimmed.to_string()
        }
    };
    if !(issuer_val.starts_with("https://") || issuer_val.starts_with("http://")) {
        return Ok(err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "issuer must be http(s)",
        ));
    }
    if let Some(ref res_url) = body.resource
        && !res_url.trim().is_empty()
        && !(res_url.trim().starts_with("https://") || res_url.trim().starts_with("http://"))
    {
        return Ok(err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "resource must be http(s)",
        ));
    }

    if let Some(at_ttl) = body.access_token_ttl_secs
        && at_ttl < 60
    {
        return Ok(err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "access_token_ttl_secs must be >= 60",
        ));
    }

    let clean_scopes = match body.scopes.as_deref() {
        Some(raw) => match repo::normalize_proxy_scopes(raw) {
            Ok(s) => s,
            Err(e) => return Ok(map_repo_err(e)),
        },
        None => Vec::new(),
    };

    let cfg = ProxyOAuthConfig {
        proxy_id: id.clone(),
        issuer: issuer_val,
        client_id: body.client_id.filter(|s| !s.trim().is_empty()),
        scopes: clean_scopes,
        audience: body.audience.filter(|s| !s.trim().is_empty()),
        resource: body.resource.filter(|s| !s.trim().is_empty()),
        pkce_required: body.pkce_required,
        jwks_cache_ttl_ms: body.jwks_cache_ttl_ms.max(10_000),
        access_token_ttl_secs: body.access_token_ttl_secs,
        updated_at: now,
    };

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        if !repo::proxy_has_dedicated_hostname(db.conn(), &id).unwrap_or(false) {
            return Ok(err_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "OAuth 2.1 requires a dedicated public hostname configured on this proxy",
            ));
        }
        let r = repo::upsert_oauth_config(db.conn(), &cfg, now);
        if r.is_ok() {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.oauth.update",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(()) => Ok((StatusCode::OK, Json(json!({ "oauth": cfg }))).into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_refresh_tokens_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        repo::list_refresh_tokens(db.conn(), &id)
    };
    match res {
        Ok(tokens) => {
            Ok((StatusCode::OK, Json(json!({ "refresh_tokens": tokens }))).into_response())
        }
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_refresh_token_revoke(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((id, token_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        let r = repo::revoke_refresh_token_by_id(db.conn(), &id, &token_id, now);
        if matches!(r, Ok(true)) {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.oauth.refresh_token.revoke",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(true) => Ok((StatusCode::OK, Json(json!({ "revoked": true }))).into_response()),
        Ok(false) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "refresh token not found or already revoked",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_clients_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        repo::list_dynamic_clients(db.conn(), &id)
    };
    match res {
        Ok(clients) => Ok((StatusCode::OK, Json(json!({ "clients": clients }))).into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_client_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((id, client_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;
    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(resp) = ensure_proxy(&state, db.conn(), &id) {
            return Ok(resp);
        }
        let r = repo::delete_dynamic_client(db.conn(), &id, &client_id);
        if matches!(r, Ok(true)) {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.oauth.client.delete",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(true) => Ok((StatusCode::OK, Json(json!({ "deleted": true }))).into_response()),
        Ok(false) => Ok(err_resp(
            StatusCode::NOT_FOUND,
            "not_found",
            "oauth dynamic client not found",
        )),
        Err(e) => Ok(map_repo_err(e)),
    }
}

pub async fn proxy_oauth_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, sess) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &sess)?;

    let res = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let r = repo::delete_oauth_config(db.conn(), &id);
        if matches!(r, Ok(true)) {
            audit_proxy(
                &state,
                db.conn(),
                sess.user_id,
                "proxy.oauth.delete",
                &id,
                now,
            );
        }
        r
    };
    match res {
        Ok(deleted) => Ok((StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response()),
        Err(e) => Ok(map_repo_err(e)),
    }
}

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

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{HeaderMap, Method, Request};
    use http_body_util::BodyExt;
    use mcp_studio_storage::accounts;
    use mcp_studio_storage::db::Db;
    use mcp_studio_storage::secrets::{KeySource, MasterKey};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tower::ServiceExt;

    const LOOPBACK: &str = "127.0.0.1";

    fn setup_control_router() -> (axum::Router, String, String) {
        let (app, _state, cookie, csrf) = setup_control_router_with_state();
        (app, cookie, csrf)
    }

    fn setup_control_router_with_state() -> (axum::Router, crate::http::SharedState, String, String)
    {
        let mut nonce = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
        let db_path = std::env::temp_dir().join(format!(
            "mcp-studio-proxy-api-test-{}.db",
            hex::encode(nonce)
        ));
        let db = Db::open(&db_path).unwrap();
        let backups = std::env::temp_dir().join("mcp-studio-proxy-api-test-backups");
        let _ = std::fs::create_dir_all(&backups);
        mcp_studio_storage::db::migrate(&db, &db_path, &backups, 0).unwrap();

        let mk = MasterKey {
            key: [0x44u8; 32].into(),
            version: 1,
            source: KeySource::Env,
            path: None,
        };
        let pepper = mcp_studio_storage::auth::derive_pepper(&mk.key[..]);
        let rt = crate::tools::ToolRuntime::new_with_options(db, 5000, pepper, mk, vec![]);
        let cfg = crate::config::Config::default();
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        let state = crate::http::build_state(
            &cfg,
            &std::env::temp_dir().to_string_lossy(),
            rt,
            None,
            logger,
        );

        let now = crate::control::now_ms();
        let user_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            accounts::create_user(db.conn(), "admin", "Admin", "hash-placeholder", now)
                .unwrap()
                .id
        };
        let (raw_sess, csrf) =
            crate::control::create_session(&state, user_id, &HeaderMap::new(), now)
                .ok()
                .unwrap();
        let cookie = format!("{}={raw_sess}", crate::control::SESSION_COOKIE);
        let app = crate::control::router(state.clone());
        (app, state, cookie, csrf)
    }

    async fn send(
        app: &axum::Router,
        method: Method,
        uri: &str,
        cookie: &str,
        csrf: Option<&str>,
        body: Option<Value>,
    ) -> (axum::http::StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", format!("{LOOPBACK}:8787"))
            .header("cookie", cookie);
        if let Some(c) = csrf {
            builder = builder.header("x-csrf-token", c);
        }
        let req = if let Some(b) = body {
            builder
                .header("content-type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn proxy_hub_crud_secrets_redaction_and_auth_api() {
        let (app, cookie, csrf) = setup_control_router();

        // 1. CSRF required on POST /api/v1/proxies
        let (st, _) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            None,
            Some(json!({ "title": "Serena Proxy" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::FORBIDDEN);

        // 2. Create proxy (progressive disclosure: title only)
        let (st, created) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            Some(&csrf),
            Some(json!({ "title": "Serena Local" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
        let pid = created["proxy"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["proxy"]["slug"].as_str(), Some("serena-local"));

        // 3. Patch target_url + AEAD secret header; verify secret value is never returned
        let target_url = format!("http://{LOOPBACK}:9123/mcp");
        let (st, patched) = send(
            &app,
            Method::PATCH,
            &format!("/api/v1/proxies/{pid}"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "target_url": target_url,
                "forwarded_headers": { "X-Client": "mcp-studio" },
                "set_secret_headers": { "X-Upstream-Key": "top-secret-999" }
            })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {patched}");
        let dumped = patched.to_string();
        assert!(
            !dumped.contains("top-secret-999"),
            "secret leaked in API response"
        );
        assert_eq!(
            patched["proxy"]["secret_headers"][0].as_str(),
            Some("X-Upstream-Key")
        );

        // 4. Enable bearer auth -> auto-generates default token, plus manual create, rotate & revoke
        let (st, bearer_auth) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mode": "bearer", "applies_to": "all" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {bearer_auth}");
        let auto_plain = bearer_auth["default_token"]["plaintext"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(auto_plain.starts_with("mcs_"));
        let auto_tid = bearer_auth["default_token"]["token"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, rot_resp) = send(
            &app,
            Method::POST,
            &format!("/api/v1/proxies/{pid}/tokens/{auto_tid}/rotate"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {rot_resp}");
        let rotated_plain = rot_resp["plaintext"].as_str().unwrap().to_string();
        assert!(rotated_plain.starts_with("mcs_"));
        assert_ne!(rotated_plain, auto_plain);
        let rotated_tid = rot_resp["token"]["id"].as_str().unwrap().to_string();

        let (st, _) = send(
            &app,
            Method::DELETE,
            &format!("/api/v1/proxies/{pid}/tokens/{rotated_tid}"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK);

        // 5. OAuth requires a dedicated hostname on this proxy; duplicate hostname rejected
        let (st_no_host, _) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mode": "oauth", "applies_to": "public_only" })),
        )
        .await;
        assert_eq!(st_no_host, axum::http::StatusCode::UNPROCESSABLE_ENTITY);

        let dedicated_host = ["serena", "local", "test"].join(".");
        let (st, cf_tun_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/tunnel"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "provider": "cloudflare",
                "hostname": dedicated_host,
            })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {cf_tun_resp}");
        assert!(
            cf_tun_resp["verify"].is_null(),
            "auto-verify must be held back before Cloudflare Remote sync completes: {cf_tun_resp}"
        );

        let (st, ext_tun_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/tunnel"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "provider": "external",
                "hostname": dedicated_host,
            })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {ext_tun_resp}");
        assert_eq!(
            ext_tun_resp["verify"]["dns_status"].as_str(),
            Some("pending")
        );

        // Second proxy cannot share the same dedicated hostname
        let (st, created2) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            Some(&csrf),
            Some(json!({ "title": "Other Proxy" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::CREATED);
        let pid2 = created2["proxy"]["id"].as_str().unwrap().to_string();
        let (st_dup, _) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid2}/tunnel"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "provider": "external",
                "hostname": dedicated_host,
            })),
        )
        .await;
        assert_eq!(st_dup, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        let _ = send(
            &app,
            Method::DELETE,
            &format!("/api/v1/proxies/{pid2}"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;

        // Multi-Auth: passthrough locally + oauth on public tunnel (no MCP scopes)
        let (st, auth_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "methods": [
                    { "method": "passthrough", "applies_to": "local_only", "enabled": true },
                    { "method": "oauth", "applies_to": "public_only", "enabled": true }
                ]
            })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {auth_resp}");
        assert_eq!(auth_resp["allows_public_tunnel"].as_bool(), Some(true));
        assert_eq!(auth_resp["has_dedicated_hostname"].as_bool(), Some(true));

        let issuer = format!("https://{dedicated_host}");
        let (st, oauth_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/oauth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "issuer": issuer })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "body: {oauth_resp}");
        assert_eq!(oauth_resp["oauth"]["scopes"], json!([]));

        // 6. List proxies & delete proxy
        let (st, list_resp) = send(&app, Method::GET, "/api/v1/proxies", &cookie, None, None).await;
        assert_eq!(st, axum::http::StatusCode::OK);
        assert_eq!(list_resp["proxies"].as_array().unwrap().len(), 1);

        // Verify GET /api/v1/proxies/{id}/client-config returns local + public endpoints without leaking secrets
        let (st_tok, new_tok_resp) = send(
            &app,
            Method::POST,
            &format!("/api/v1/proxies/{pid}/tokens"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st_tok, axum::http::StatusCode::CREATED);
        let secret_plain = new_tok_resp["plaintext"].as_str().unwrap().to_string();
        assert!(secret_plain.starts_with("mcs_"));

        let (st_cfg, cfg_resp) = send(
            &app,
            Method::GET,
            &format!("/api/v1/proxies/{pid}/client-config"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st_cfg, axum::http::StatusCode::OK, "body: {cfg_resp}");
        let cfg_dump = cfg_resp.to_string();
        assert!(
            !cfg_dump.contains(&secret_plain),
            "stored proxy token must never leak in /client-config"
        );
        assert!(
            !cfg_dump.contains("top-secret-999"),
            "AEAD secret header must never leak in /client-config"
        );
        assert_eq!(cfg_resp["data"]["target_type"], "proxy");
        assert_eq!(
            cfg_resp["data"]["public"]["streamable_url"],
            format!("https://{dedicated_host}/mcp")
        );
        assert_eq!(
            cfg_resp["data"]["auth"]["oauth"]["issuer"],
            format!("https://{dedicated_host}")
        );
        assert_eq!(
            cfg_resp["data"]["auth"]["token_placeholder"],
            "<PASTE_YOUR_MCS_TOKEN>"
        );

        let (st, del_resp) = send(
            &app,
            Method::DELETE,
            &format!("/api/v1/proxies/{pid}"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK);
        assert_eq!(del_resp["deleted"].as_bool(), Some(true));
    }

    #[tokio::test]
    async fn as_d1_api_mcp_mode_public_edge_auth_guard_and_scoped_tokens() {
        let (app, cookie, csrf) = setup_control_router();

        // 1. Create defaults to transparent
        let (st, created) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            Some(&csrf),
            Some(json!({ "title": "Coordinated API Proxy" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
        assert_eq!(created["proxy"]["mcp_mode"].as_str(), Some("transparent"));
        let pid = created["proxy"]["id"].as_str().unwrap().to_string();

        // 2. Configure external public tunnel while auth is still passthrough + confirm=true
        let (st_tun, tun_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/tunnel"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "provider": "external",
                "hostname": "coord-guard.example.test",
                "confirm_target_handles_auth": true
            })),
        )
        .await;
        assert_eq!(st_tun, axum::http::StatusCode::OK, "body: {tun_resp}");

        // 3. Switching to coordinated while publicly exposed with passthrough MUST fail with 422
        let (st_deny, deny_resp) = send(
            &app,
            Method::PATCH,
            &format!("/api/v1/proxies/{pid}"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mcp_mode": "coordinated" })),
        )
        .await;
        assert_eq!(
            st_deny,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "body: {deny_resp}"
        );
        assert_eq!(deny_resp["error"]["code"].as_str(), Some("invalid_config"));

        // 4. Enable Edge Bearer auth (disabling public passthrough), then switch to coordinated succeeds!
        let (st_auth, _) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mode": "bearer", "applies_to": "all" })),
        )
        .await;
        assert_eq!(st_auth, axum::http::StatusCode::OK);

        let (st_ok, ok_resp) = send(
            &app,
            Method::PATCH,
            &format!("/api/v1/proxies/{pid}"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mcp_mode": "coordinated" })),
        )
        .await;
        assert_eq!(st_ok, axum::http::StatusCode::OK, "body: {ok_resp}");
        assert_eq!(ok_resp["proxy"]["mcp_mode"].as_str(), Some("coordinated"));
        assert_eq!(
            ok_resp["proxy"]["allows_public_tunnel"].as_bool(),
            Some(true)
        );

        // 5. Attempting to re-enable public passthrough while coordinated + public tunnel is rejected!
        let (st_re_pass, re_pass_resp) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mode": "passthrough", "applies_to": "all" })),
        )
        .await;
        assert_eq!(
            st_re_pass,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "body: {re_pass_resp}"
        );

        // 6. Create scoped proxy token with gh:write
        let (st_tok, tok_resp) = send(
            &app,
            Method::POST,
            &format!("/api/v1/proxies/{pid}/tokens"),
            &cookie,
            Some(&csrf),
            Some(json!({ "expires_in_days": 30, "scopes": ["gh:write"] })),
        )
        .await;
        assert_eq!(st_tok, axum::http::StatusCode::CREATED, "body: {tok_resp}");
        assert_eq!(tok_resp["token"]["scopes"], json!(["gh:write"]));
    }

    #[tokio::test]
    async fn aud_a2_02_proxy_hub_endpoints_propagate_db_errors() {
        let (app, state, cookie, csrf) = setup_control_router_with_state();
        let (st, created) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            Some(&csrf),
            Some(json!({ "title": "Err Prop Proxy" })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
        let pid = created["proxy"]["id"].as_str().unwrap().to_string();

        // 1. Drop proxy_api_tokens -> auth GET, client-config, and bearer auth PUT return 500 db_error.
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute("DROP TABLE proxy_api_tokens", [])
                .unwrap();
        }
        let (st_auth, body_auth) = send(
            &app,
            Method::GET,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st_auth, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body_auth["error"]["code"], "db_error");

        let (st_cfg, body_cfg) = send(
            &app,
            Method::GET,
            &format!("/api/v1/proxies/{pid}/client-config"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st_cfg, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body_cfg["error"]["code"], "db_error");

        let (st_put, body_put) = send(
            &app,
            Method::PUT,
            &format!("/api/v1/proxies/{pid}/auth"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mode": "bearer", "applies_to": "all" })),
        )
        .await;
        assert_eq!(st_put, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body_put["error"]["code"], "db_error");

        // 2. Drop proxy_auth_methods -> proxy view GET, auth GET, client-config, and coordinated PATCH return 500 db_error.
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute("DROP TABLE proxy_auth_methods", [])
                .unwrap();
        }
        for uri in [
            format!("/api/v1/proxies/{pid}"),
            format!("/api/v1/proxies/{pid}/auth"),
            format!("/api/v1/proxies/{pid}/client-config"),
        ] {
            let (st_err, body_err) = send(&app, Method::GET, &uri, &cookie, None, None).await;
            assert_eq!(
                st_err,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "uri: {uri}"
            );
            assert_eq!(body_err["error"]["code"], "db_error", "uri: {uri}");
        }
        let (st_patch, body_patch) = send(
            &app,
            Method::PATCH,
            &format!("/api/v1/proxies/{pid}"),
            &cookie,
            Some(&csrf),
            Some(json!({ "mcp_mode": "coordinated", "host": "0.0.0.0" })),
        )
        .await;
        assert_eq!(st_patch, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body_patch["error"]["code"], "db_error");
    }

    #[tokio::test]
    async fn t_sh_12_proxy_tunnel_get_fails_closed_on_policy_db_error() {
        use std::sync::atomic::Ordering;

        let (app, state, cookie, csrf) = setup_control_router_with_state();
        let (st, created) = send(
            &app,
            Method::POST,
            "/api/v1/proxies",
            &cookie,
            Some(&csrf),
            Some(json!({
                "title": "TSH12 Tunnel Get",
                "target_url": "https://example.com/mcp",
                "transport": "streamable",
                "host": "127.0.0.1"
            })),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::CREATED);
        let pid = created["proxy"]["id"].as_str().unwrap().to_string();

        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute("DROP TABLE proxy_auth_methods", [])
                .unwrap();
        }
        let (st_err, body_err) = send(
            &app,
            Method::GET,
            &format!("/api/v1/proxies/{pid}/tunnel"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st_err, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body_err["error"]["code"], "db_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );
    }
}
