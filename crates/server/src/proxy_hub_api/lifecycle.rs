//! Proxy instance CRUD, lifecycle actions, and target reachability probes.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::proxy_hub::{self, ProxyRestartOptions};
use mcp_studio_core::cors::CorsConfig;
use mcp_studio_storage::proxy_hub::{self as repo, NewProxyInstance, ProxyInstancePatch};

use super::{
    audit_proxy, build_proxy_view, default_true, ensure_proxy, err_resp, map_action_err,
    map_repo_err, parse_optional_json,
};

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
