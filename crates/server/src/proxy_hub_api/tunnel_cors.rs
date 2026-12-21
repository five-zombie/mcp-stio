//! Proxy tunnel configuration, lifecycle actions, DNS verification, and CORS settings.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_core::cors::CorsConfig;
use mcp_studio_storage::proxy_hub::{self as repo, ProxyHubError, ProxyInstancePatch};

use super::{
    audit_proxy, ensure_proxy, err_resp, map_action_err, map_repo_err, sync_proxy_cloudflare_status,
};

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
