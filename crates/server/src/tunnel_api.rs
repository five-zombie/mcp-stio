//! Control Plane API for Tunnel, Domain & Public Access (F5: T-5.1–T-5.9;
//! docs/control-plane-api.md §5.7).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::tunnel::{TUNNEL_SECRET_NAME, dns_instructions};
use mcp_studio_core::cors;
use mcp_studio_storage::operations::{self, OperationError};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnels::{self, TunnelConfig, TunnelError};
use mcp_studio_storage::workspaces;

fn map_tunnel_err(e: TunnelError) -> ApiError {
    match e {
        TunnelError::InvalidProvider => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "provider must be none, cloudflare, generic, external, ngrok, tailscale, or bore",
        ),
        TunnelError::InvalidHostname => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "public hostname is invalid",
        ),
        TunnelError::InvalidPublicUrl => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "public_url must be a valid http/https URL",
        ),
        TunnelError::InvalidCfAccessConfig => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "Cloudflare Access team_domain, aud, or jwks_url is invalid",
        ),
        TunnelError::InvalidCloudflareRemoteConfig(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        TunnelError::DuplicateDomain => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "hostname or public_url is already used by another workspace",
        ),
        TunnelError::NotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "workspace domain not found",
        ),
        TunnelError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "tunnel database error",
        ),
    }
}

fn ensure_ws(state: &SharedState, id: &str) -> Result<workspaces::Workspace, ApiError> {
    let db = mcp_studio_core::lock(&state.runtime.db);
    workspaces::get(db.conn(), id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

/// `GET /api/v1/tunnel/cloudflared/status` — detect the binary, CLI/service processes, listening ports, and `cloudflared` startup supervision.
pub async fn cloudflared_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let st_bg = state.clone();
    let probe = tokio::task::spawn_blocking(move || st_bg.control.tunnels.probe_cloudflared())
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to check the local cloudflared status",
            )
        })?;
    Ok(Json(json!({ "data": probe })).into_response())
}

/// `GET /api/v1/workspaces/{id}/tunnel` — config + runtime + DNS + instructions (without the token).
pub async fn tunnel_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_ws(&state, &id)?;

    let (cfg, rt, has_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let cfg = tunnels::get_config(db.conn(), &ws.id).map_err(map_tunnel_err)?;
        let rt = tunnels::get_runtime(db.conn(), &ws.id).map_err(map_tunnel_err)?;
        let has_tok = secrets::has_secret(
            db.conn(),
            SecretOwnerType::Tunnel,
            &ws.id,
            TUNNEL_SECRET_NAME,
        )
        .unwrap_or(false);
        (cfg, rt, has_tok)
    };

    let cfg = cfg.unwrap_or(TunnelConfig {
        workspace_id: ws.id.clone(),
        provider: "none".into(),
        hostname: None,
        public_url: None,
        command: None,
        auto_start: false,
        health_path: "/health".into(),
        trusted_proxy_cidrs_json: "[]".into(),
        verify_public_url: false,
        cf_access_team_domain: None,
        cf_access_aud: None,
        cf_access_jwks_url: None,
        updated_at: 0,
    });
    let cidrs: Vec<String> = serde_json::from_str(&cfg.trusted_proxy_cidrs_json).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "invalid trusted_proxy_cidrs configuration",
        )
    })?;
    let instructions = dns_instructions(&cfg);
    let reconnects = state.control.tunnels.reconnect_count(&ws.id);

    // Sync the runtime status when the `cloudflare` provider uses an external daemon (service/CLI).
    let mut rt_status = rt
        .as_ref()
        .map(|r| r.runtime_status.clone())
        .unwrap_or_else(|| "stopped".into());
    let dns_status = rt
        .as_ref()
        .map(|r| r.dns_status.clone())
        .unwrap_or_else(|| "pending".into());
    let mut last_checked_at = rt.as_ref().and_then(|r| r.last_checked_at);
    let mut last_error = rt.as_ref().and_then(|r| r.last_error.clone());

    if cfg.provider == "cloudflare" {
        let st_bg = state.clone();
        if let Ok(probe) =
            tokio::task::spawn_blocking(move || st_bg.control.tunnels.probe_cloudflared()).await
            && (probe.service_running || probe.cli_running)
        {
            let listener_running = state.control.supervisor.is_running(&ws.id);
            let allows_public = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                mcp_studio_storage::auth::workspace_allows_public_auth(db.conn(), &ws.id).map_err(
                    |e| {
                        state
                            .runtime
                            .metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        state.control.logger.warn(
                            "failed to evaluate workspace public auth policy",
                            &[
                                crate::logging::field("workspace_id", &ws.id),
                                crate::logging::field("error", &e.to_string()),
                            ],
                        );
                        ApiError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "db_error",
                            "failed to evaluate workspace public auth policy",
                        )
                    },
                )?
            };
            let (synced_status, synced_err) = if !allows_public {
                (
                    "degraded",
                    Some(
                        "no public-capable auth method is active; enable bearer or oauth for public access"
                            .into(),
                    ),
                )
            } else if listener_running {
                ("running", None)
            } else {
                ("degraded", Some("local listener is not running".into()))
            };
            if rt_status != synced_status || last_error != synced_err {
                let db = mcp_studio_core::lock(&state.runtime.db);
                if let Err(e) = tunnels::upsert_runtime(
                    db.conn(),
                    &tunnels::TunnelRuntime {
                        workspace_id: ws.id.clone(),
                        runtime_status: synced_status.to_string(),
                        dns_status: dns_status.clone(),
                        last_checked_at: Some(now),
                        last_error: synced_err.clone(),
                        updated_at: now,
                    },
                ) {
                    state.control.logger.warn(
                        "failed to sync cloudflared tunnel_runtime",
                        &[
                            crate::logging::field("workspace_id", &ws.id),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                }
            }
            rt_status = synced_status.to_string();
            last_checked_at = Some(now);
            last_error = synced_err;
        }
    }

    Ok(Json(json!({
        "data": {
            "workspace_id": ws.id,
            "auth_mode": ws.auth_mode,
            "config": {
                "provider": cfg.provider,
                "hostname": cfg.hostname,
                "public_url": cfg.public_url,
                "command": cfg.command,
                "auto_start": cfg.auto_start,
                "health_path": cfg.health_path,
                "trusted_proxy_cidrs": cidrs,
                "verify_public_url": cfg.verify_public_url,
                "cf_access_team_domain": cfg.cf_access_team_domain,
                "cf_access_aud": cfg.cf_access_aud,
                "cf_access_jwks_url": cfg.cf_access_jwks_url,
                "has_token": has_token,
            },
            "runtime": {
                "runtime_status": rt_status,
                "dns_status": dns_status,
                "last_checked_at": last_checked_at,
                "last_error": last_error,
                "reconnects": reconnects,
            },
            "dns_instructions": instructions,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct TunnelPutBody {
    pub provider: String,
    pub hostname: Option<String>,
    pub public_url: Option<String>,
    pub command: Option<String>,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default = "default_health_path")]
    pub health_path: String,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub verify_public_url: bool,
    #[serde(default)]
    pub cf_access_team_domain: Option<String>,
    #[serde(default)]
    pub cf_access_aud: Option<String>,
    #[serde(default)]
    pub cf_access_jwks_url: Option<String>,
    /// Write-only: never returned in GET. An empty string removes the token.
    pub token: Option<String>,
}

fn default_health_path() -> String {
    "/health".into()
}

/// `PUT /api/v1/workspaces/{id}/tunnel` — save the tunnel configuration + a write-only token.
pub async fn tunnel_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TunnelPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    // Validate every CIDR before saving.
    if cors::parse_cidrs(&body.trusted_proxy_cidrs).is_err() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "trusted_proxy_cidrs contains an invalid CIDR",
        ));
    }

    let cfg = TunnelConfig {
        workspace_id: ws.id.clone(),
        provider: body.provider,
        hostname: body.hostname,
        public_url: body.public_url,
        command: body.command,
        auto_start: body.auto_start,
        health_path: body.health_path,
        trusted_proxy_cidrs_json: serde_json::to_string(&body.trusted_proxy_cidrs)
            .unwrap_or_else(|_| "[]".into()),
        verify_public_url: body.verify_public_url,
        cf_access_team_domain: body.cf_access_team_domain,
        cf_access_aud: body.cf_access_aud,
        cf_access_jwks_url: body.cf_access_jwks_url,
        updated_at: now,
    };

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        tunnels::upsert_config(db.conn(), &cfg, now).map_err(map_tunnel_err)?;

        if let Some(tok) = &body.token {
            if tok.is_empty() {
                secrets::delete_secret(
                    db.conn(),
                    SecretOwnerType::Tunnel,
                    &ws.id,
                    TUNNEL_SECRET_NAME,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to delete the tunnel token",
                    )
                })?;
            } else {
                let kv = secrets::current_key_version(db.conn()).map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to read current key_version",
                    )
                })?;
                secrets::put_secret(
                    db.conn(),
                    &state.runtime.master_key.key,
                    kv,
                    SecretOwnerType::Tunnel,
                    &ws.id,
                    TUNNEL_SECRET_NAME,
                    tok.as_bytes(),
                    now,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to save the encrypted tunnel token",
                    )
                })?;
            }
        }

        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel.config_update",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
    }
    state.runtime.invalidate_workspace_meta(&ws.id);

    let has_host = cfg.provider != "none"
        && cfg
            .hostname
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty());
    let check_outcome = if has_host {
        let st_bg = state.clone();
        let ws_bg = ws.id.clone();
        tokio::task::spawn_blocking(move || st_bg.control.tunnels.verify(&st_bg, &ws_bg, now))
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };

    Ok(Json(json!({
        "data": {
            "ok": true,
            "check": check_outcome,
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/tunnel/actions/start`
pub async fn tunnel_start(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    // Reject immediately with 422 when no public-capable auth method is enabled (D42).
    let allows_public = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::workspace_allows_public_auth(db.conn(), &ws.id).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to evaluate workspace public auth policy",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to evaluate workspace public auth policy",
            )
        })?
    };
    if !allows_public {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "public_requires_auth",
            "a workspace with no public-capable auth method (bearer/oauth) may not be exposed publicly",
        ));
    }

    let op = enqueue_tunnel_op(&state, &ws.id, "tunnel.start", now)?;
    let st_bg = state.clone();
    let ws_bg = ws.id.clone();
    let start_res =
        tokio::task::spawn_blocking(move || st_bg.control.tunnels.start(&st_bg, &ws_bg, now))
            .await
            .map_err(|_| {
                finish_tunnel_op(
                    &state,
                    &op.id,
                    "failed",
                    Some("internal_error"),
                    Some("worker tunnel start failed"),
                    now_ms(),
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "worker tunnel start failed",
                )
            })?;
    match start_res {
        Ok(out) => {
            finish_tunnel_op(&state, &op.id, "succeeded", None, None, now_ms());
            write_tunnel_audit(&state, auth.user_id, &ws.id, "tunnel.start", now_ms());
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "succeeded",
                        "runtime_status": out.runtime_status,
                        "dns_status": out.dns_status,
                        "provider": out.provider,
                    }
                })),
            )
                .into_response())
        }
        Err(err) => {
            finish_tunnel_op(
                &state,
                &op.id,
                "failed",
                Some(err.code),
                Some(&err.message),
                now_ms(),
            );
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "failed",
                        "error_code": err.code,
                        "error_message": err.message,
                    }
                })),
            )
                .into_response())
        }
    }
}

/// `POST /api/v1/workspaces/{id}/tunnel/actions/stop`
pub async fn tunnel_stop(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let op = enqueue_tunnel_op(&state, &ws.id, "tunnel.stop", now)?;
    let st_bg = state.clone();
    let ws_bg = ws.id.clone();
    tokio::task::spawn_blocking(move || st_bg.control.tunnels.stop(&st_bg, &ws_bg, now))
        .await
        .map_err(|_| {
            finish_tunnel_op(
                &state,
                &op.id,
                "failed",
                Some("internal_error"),
                Some("worker tunnel stop failed"),
                now_ms(),
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "worker tunnel stop failed",
            )
        })?;
    finish_tunnel_op(&state, &op.id, "succeeded", None, None, now_ms());
    write_tunnel_audit(&state, auth.user_id, &ws.id, "tunnel.stop", now_ms());

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "data": {
                "operation_id": op.id,
                "state": "succeeded",
                "runtime_status": "stopped",
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tunnel/actions/restart`
pub async fn tunnel_restart(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let allows_public = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::workspace_allows_public_auth(db.conn(), &ws.id).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to evaluate workspace public auth policy",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to evaluate workspace public auth policy",
            )
        })?
    };
    if !allows_public {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "public_requires_auth",
            "a workspace with no public-capable auth method (bearer/oauth) may not be exposed publicly",
        ));
    }

    let op = enqueue_tunnel_op(&state, &ws.id, "tunnel.restart", now)?;
    let st_bg = state.clone();
    let ws_bg = ws.id.clone();
    let restart_res =
        tokio::task::spawn_blocking(move || st_bg.control.tunnels.restart(&st_bg, &ws_bg, now))
            .await
            .map_err(|_| {
                finish_tunnel_op(
                    &state,
                    &op.id,
                    "failed",
                    Some("internal_error"),
                    Some("worker tunnel restart failed"),
                    now_ms(),
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "worker tunnel restart failed",
                )
            })?;
    match restart_res {
        Ok(out) => {
            finish_tunnel_op(&state, &op.id, "succeeded", None, None, now_ms());
            write_tunnel_audit(&state, auth.user_id, &ws.id, "tunnel.restart", now_ms());
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "succeeded",
                        "runtime_status": out.runtime_status,
                        "dns_status": out.dns_status,
                    }
                })),
            )
                .into_response())
        }
        Err(err) => {
            finish_tunnel_op(
                &state,
                &op.id,
                "failed",
                Some(err.code),
                Some(&err.message),
                now_ms(),
            );
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "failed",
                        "error_code": err.code,
                        "error_message": err.message,
                    }
                })),
            )
                .into_response())
        }
    }
}

/// `POST /api/v1/workspaces/{id}/tunnel/verify` — check DNS + public health (T-5.5).
pub async fn tunnel_verify(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let state_bg = state.clone();
    let ws_id = ws.id.clone();
    let out = tokio::task::spawn_blocking(move || {
        state_bg.control.tunnels.verify(&state_bg, &ws_id, now)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "worker tunnel verify failed",
        )
    })?
    .map_err(|_| {
        ApiError::new(
            StatusCode::CONFLICT,
            "tunnel_unavailable",
            "tunnel is not configured",
        )
    })?;

    Ok(Json(json!({
        "data": {
            "dns_status": out.dns_status,
            "resolved_ips": out.resolved_ips,
            "public_reachable": out.public_reachable,
            "health_status": out.health_status,
            "health_detail": out.health_detail,
            "dns_instructions": out.instructions,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------------------
// Multi-Domain & Domain History API (F19: T-19.1)
// ---------------------------------------------------------------------------

/// `GET /api/v1/workspaces/{id}/domains`
pub async fn domains_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_ws(&state, &id)?;
    let domains = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        tunnels::list_domains(db.conn(), &ws.id).map_err(map_tunnel_err)?
    };
    Ok(Json(json!({ "data": domains })).into_response())
}

#[derive(Deserialize)]
pub struct DomainAddBody {
    pub hostname: String,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub is_primary: bool,
}

/// `POST /api/v1/workspaces/{id}/domains`
pub async fn domains_add(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DomainAddBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let dom = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let dom = tunnels::add_domain(
            db.conn(),
            &ws.id,
            &body.hostname,
            body.public_url.as_deref(),
            body.is_primary,
            now,
        )
        .map_err(map_tunnel_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "workspace.domain.add",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
        dom
    };
    state.runtime.invalidate_workspace_meta(&ws.id);
    Ok((StatusCode::CREATED, Json(json!({ "data": dom }))).into_response())
}

/// `POST /api/v1/workspaces/{id}/domains/{domain_id}/primary`
pub async fn domains_promote_primary(
    State(state): State<SharedState>,
    Path((id, domain_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let dom = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let dom = tunnels::promote_primary_domain(db.conn(), &ws.id, &domain_id, now)
            .map_err(map_tunnel_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "workspace.domain.promote_primary",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
        dom
    };
    state.runtime.invalidate_workspace_meta(&ws.id);
    Ok(Json(json!({ "data": dom })).into_response())
}

/// `POST /api/v1/workspaces/{id}/domains/{domain_id}/verify`
pub async fn domains_verify(
    State(state): State<SharedState>,
    Path((id, domain_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let st_bg = state.clone();
    let ws_id = ws.id.clone();
    let dom_id = domain_id.clone();
    let (dom, out) = tokio::task::spawn_blocking(move || {
        st_bg
            .control
            .tunnels
            .verify_domain(&st_bg, &ws_id, &dom_id, now)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "worker domain verify failed",
        )
    })?
    .map_err(|e| match e.code {
        "not_found" => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "workspace domain not found",
        ),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "domain verify failed",
        ),
    })?;

    Ok(Json(json!({
        "data": {
            "domain": dom,
            "dns_status": out.dns_status,
            "resolved_ips": out.resolved_ips,
            "public_reachable": out.public_reachable,
            "health_status": out.health_status,
            "health_detail": out.health_detail,
            "dns_instructions": out.instructions,
        }
    }))
    .into_response())
}

/// `DELETE /api/v1/workspaces/{id}/domains/{domain_id}`
pub async fn domains_delete(
    State(state): State<SharedState>,
    Path((id, domain_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_ws(&state, &id)?;

    let deleted = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ok =
            tunnels::remove_domain(db.conn(), &ws.id, &domain_id, now).map_err(map_tunnel_err)?;
        if ok {
            let uid = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                db.conn(),
                "user",
                Some(&uid),
                "workspace.domain.remove",
                Some("workspace"),
                Some(&ws.id),
                now,
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "workspace domain not found",
        ));
    }
    state.runtime.invalidate_workspace_meta(&ws.id);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /api/v1/workspaces/{id}/domains/history`
pub async fn domains_history(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = ensure_ws(&state, &id)?;
    let entries = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        tunnels::list_domain_history(db.conn(), &ws.id, 100).map_err(map_tunnel_err)?
    };
    Ok(Json(json!({ "data": entries })).into_response())
}

fn enqueue_tunnel_op(
    state: &SharedState,
    ws_id: &str,
    kind: &str,
    now: i64,
) -> Result<operations::Operation, ApiError> {
    let db = mcp_studio_core::lock(&state.runtime.db);
    let op = operations::enqueue(db.conn(), Some(ws_id), kind, now).map_err(|e| match e {
        OperationError::Busy(_) => ApiError::new(
            StatusCode::CONFLICT,
            "workspace_busy",
            "workspace is running another operation",
        ),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to create the tunnel operation",
        ),
    })?;
    if let Err(e) = operations::mark_running(db.conn(), &op.id, now) {
        state.control.logger.warn(
            "failed to mark the tunnel operation as running",
            &[
                crate::logging::field("workspace_id", ws_id),
                crate::logging::field("error", &e.to_string()),
            ],
        );
    }
    Ok(op)
}

fn finish_tunnel_op(
    state: &SharedState,
    op_id: &str,
    op_state: &str,
    code: Option<&str>,
    msg: Option<&str>,
    now: i64,
) {
    let db = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = operations::mark_finished(db.conn(), op_id, op_state, code, msg, now) {
        state.control.logger.warn(
            "failed to finish the tunnel operation",
            &[crate::logging::field("error", &e.to_string())],
        );
    }
}

fn write_tunnel_audit(
    state: &SharedState,
    user_id: i64,
    workspace_id: &str,
    action: &str,
    now: i64,
) {
    let db = mcp_studio_core::lock(&state.runtime.db);
    let uid = user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        db.conn(),
        "user",
        Some(&uid),
        action,
        Some("workspace"),
        Some(workspace_id),
        now,
    );
}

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
            "mcp-studio-f5-{}-{n}-{}",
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
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        let h = mcp_studio_storage::accounts::hash_password("strong-pass-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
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

    async fn read_json(res: Response) -> serde_json::Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn f5_tunnel_auth_none_rejected_external_degraded_token_write_only_and_cors_preflight() {
        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // 1. Save the external tunnel config + secret token (write-only)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "provider": "external",
                            "hostname": "mcp.example.com",
                            "public_url": "https://mcp.example.com",
                            "trusted_proxy_cidrs": ["127.0.0.1/32"],
                            "token": "cf-secret-super-999"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // GET tunnel never leaks the plaintext token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = read_json(res).await;
        assert_eq!(body["data"]["config"]["has_token"], true);
        assert!(!body.to_string().contains("cf-secret-super-999"));

        // 2. Workspace is still auth_mode='none' → starting the tunnel is REJECTED 422 public_requires_auth
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/actions/start"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(res).await["error"]["code"],
            "public_requires_auth"
        );

        // 3. Change auth_mode → bearer, then start the external tunnel → 202 (degraded because the local listener is down)
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::set_auth_mode(db.conn(), ws_id, "bearer", now_ms()).unwrap();
        }
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/actions/start"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let start_json = read_json(res).await;
        assert_eq!(start_json["data"]["state"], "succeeded");
        assert_eq!(start_json["data"]["runtime_status"], "degraded");

        // 4. Verify the domain → returns dns_status + instructions
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/verify"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            read_json(res).await["data"]["dns_instructions"]
                .as_str()
                .unwrap()
                .contains("mcp.example.com")
        );

        // 5. Preflight OPTIONS /mcp to the public_url origin is answered 204 WITHOUT auth + MCP headers;
        //    the actual POST /mcp without a token is STILL rejected 401!
        let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
        let pre = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/mcp")
                    .header("origin", "https://mcp.example.com")
                    .header("access-control-request-method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            pre.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://mcp.example.com")
        );
        assert_eq!(
            pre.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("Origin")
        );
        assert!(
            pre.headers()
                .get("access-control-expose-headers")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("Mcp-Session-Id")
        );

        // A foreign origin is rejected by the preflight without Access-Control-Allow-Origin
        let bad_pre = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/mcp")
                    .header("origin", "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_pre.status(), StatusCode::FORBIDDEN);
        assert!(
            bad_pre
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        // POST /mcp without a token is still rejected 401 even with a valid origin
        let post_no_auth = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("origin", "https://mcp.example.com")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_no_auth.status(), StatusCode::UNAUTHORIZED);

        // 6. Stop the tunnel
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/actions/stop"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        assert_eq!(read_json(res).await["data"]["runtime_status"], "stopped");

        // 7. Probe the local cloudflared status (binary, CLI/service processes, startup unit)
        let res = control::router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/tunnel/cloudflared/status")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let probe = read_json(res).await;
        assert!(probe["data"]["installed"].is_boolean());
        assert!(probe["data"]["any_running"].is_boolean());
        assert!(probe["data"]["startup_service"]["configured"].is_boolean());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f17_policy_dsl_crud_test_and_mcp_boundary_policy_denied() {
        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // 1. Default policy GET returns empty ruleset
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = read_json(res).await;
        assert_eq!(body["data"]["policy"]["mode"], "deny_overrides");
        assert_eq!(body["data"]["policy"]["rules"].as_array().unwrap().len(), 0);

        // 2. Invalid rule (duplicate id) rejected with 422 invalid_policy
        let bad_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "mode": "deny_overrides",
                            "default_effect": "allow",
                            "rules": [
                                { "id": "dup", "effect": "deny", "when": { "tool": "ticket.*" } },
                                { "id": "dup", "effect": "allow", "when": { "tool": "ticket.list" } }
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(read_json(bad_res).await["error"]["code"], "invalid_policy");

        // 3. Save valid Policy DSL: deny ticket.list for any agent and deny path *.env*
        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "mode": "deny_overrides",
                            "default_effect": "allow",
                            "rules": [
                                {
                                    "id": "deny-ticket-list",
                                    "effect": "deny",
                                    "when": { "tool": "ticket.list" }
                                },
                                {
                                    "id": "deny-env-path",
                                    "effect": "deny",
                                    "when": { "tool": "file.*", "path": "*.env*" }
                                }
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        // 4. Dry-run test endpoint evaluates stored policy deterministically
        let test_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/policy/test"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "tool": "file.read",
                            "path": "secrets/.env.local",
                            "session_source": "body_uuid"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(test_res.status(), StatusCode::OK);
        let dec = read_json(test_res).await;
        assert_eq!(dec["data"]["decision"]["allowed"], false);
        assert_eq!(dec["data"]["decision"]["matched_rule_id"], "deny-env-path");

        // 5. Actual MCP tools/call hits Policy DSL BEFORE queue and returns 403 policy_denied
        let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
        let call_res = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 42,
                            "method": "tools/call",
                            "params": {
                                "name": "ticket.list",
                                "arguments": { "session_id": null }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(call_res.status(), StatusCode::FORBIDDEN);
        let err_body = read_json(call_res).await;
        assert_eq!(err_body["error"]["data"]["code"], "policy_denied");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f17_cf_access_jwt_edge_validation_and_new_tunnel_providers() {
        use std::io::{Read, Write};

        let (dir, state, cookie, csrf) = setup_state();
        state.runtime.set_allow_private_dev(true);
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // Test RSA keypair (test-only) matching JWKS served by local mock server.
        const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCoz4JQZjMvKoUZ
K7cDwgZKn8cKs5qnFrnnTLYHyipqq822YF7IzeJSMJoN9DSPrUKwKYPznq0EJCIs
Nu7hua0LNoFVtk7WI1G6hdpp+5xogyp1TXWxvsKAzW5vo6SKXaLKcmfG2n/uAu+V
p/kRNnMyhBixYizLU0YfjtpnuugcGUxdhEQd/R5H/JMhsgvgm6sNRmdZhkyBLxKA
6wVCrl6+Nm52vfrCN1+aWmePUrEJXh7Xy9SfZNT0j27H4TOiWIS5S3kZeV30RhQ/
vJPInuGOEiDkJZKBa1uL4xG4LdBrlXeYrwjw/ofAG39upE9lD27ISOqj1yZXfYDL
46+vncjFAgMBAAECggEAApRRvZQjbGJ1ei0i0ksb5TGMG/WZDVnF2qYkV2/5rGfl
K2WcCDtKp7D/WGFkQISIJCzx6TRuZ20GiAf1nigcmxWQHx6xi4i0eBD9rOiV7E6V
//UnzsNRHdIZcvc+103IgZ0+NU/K7FEsZdiLXFZG9d+3w/MFdlovO6b6/JOxdhZF
5oOJQjciYK1oAcGaDpshfyKTGL2TzQhEwwb++AzFhENqgE2MXoM6cFYWsNpRznDU
sbwPnQJ0bAVL/7TRbLZXUWTsDh4P2FlmOq6zPf/0tLgwQ+RgN5SBsTB3sLCx0JlX
5f7s0m+mYHSsAUtK9VOw5s/nGeo7qiG92cB4SYtGGQKBgQDV7JBiUir1DgiB0UYF
n5MrNXqh5VqXIoq4SnldE4dK/zGZbLe82rRht2wvp1/VxyLp4JXql1wwO/CIVg2/
BDJVJdriTLSNonGTRwnPrKPmiGV6/QvED5RPMd3bfm7nOkk9sJaNLgyMtbtUglnK
6XXU8ffKkz5sMVK/dF8wzQs8ewKBgQDKA2emRkX0ajAlggnncdpWwO1Mzn9Dvw/Q
0NZh6L1FlpXD2FZ1+TwIa5YDeWiZilFfzxjv7rog4gdRFmkXzPj83k1pTfA+autT
IYV6G45d7BPpziivRGLRKKjWHw9omzFu5V40EZBF+g+Uko/U1U2stHvmN6oPrXUN
7d+dFkkrvwKBgHwx+yEZ0xayLv4vIRfirO5I/gk/vng/9YlIs2z2CXXg8krAc2uR
DWgttQF1io3yLrLZUDAB7+OQ6PQ+AX0EUrRcZdc78RbJWGbIt0l6US1lwoTEpDAP
W2se6E6l+H0Fub+25bDRKzgFydwmUTscjuwyDkntcjAd8ox0Y09Ru1RBAoGAQPcf
WiW3UYbkvOs47Cl9IfEhX1X5L3w+RdUjXJFQbRSkTTtBcucYG00eDTf6H4aP7NPZ
HTAUw4Zs+/LNEU5ltEx5cKgT3r7btvxMxJwgCKxnKwWVp+fCL6l3woRynB1spFE3
Hl+Xmil04T7Q6o0+UZApWDwGgMwznKsnAomsNlkCgYEAswoHIa62xiE897YxUktt
z9kt/ycWWK/1C7iyHoSifK067sccHFuEF5Tum7nl52c0z6e4Pfcu24eddFs1mkbq
IOhNSXXIvYX7P+nDV5baOcEA5rXNFdRsQKCMGKMw8J4h0N8kYVF8OtxpGNhFQrpn
LW+sxsD83UbTkMOaquwR5Ec=
-----END PRIVATE KEY-----";

        const JWKS_BODY: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"cf-key-1","n":"qM-CUGYzLyqFGSu3A8IGSp_HCrOapxa550y2B8oqaqvNtmBeyM3iUjCaDfQ0j61CsCmD856tBCQiLDbu4bmtCzaBVbZO1iNRuoXaafucaIMqdU11sb7CgM1ub6Okil2iynJnxtp_7gLvlaf5ETZzMoQYsWIsy1NGH47aZ7roHBlMXYREHf0eR_yTIbIL4JurDUZnWYZMgS8SgOsFQq5evjZudr36wjdfmlpnj1KxCV4e18vUn2TU9I9ux-EzoliEuUt5GXld9EYUP7yTyJ7hjhIg5CWSgWtbi-MRuC3Qa5V3mK8I8P6HwBt_bqRPZQ9uyEjqo9cmV32Ay-Ovr53IxQ","e":"AQAB"}]}"#;

        let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = std::net::TcpListener::bind(bind_addr).unwrap();
        let addr = listener.local_addr().unwrap();
        let _jwks_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    JWKS_BODY.len(),
                    JWKS_BODY
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let jwks_url = format!("http://{addr}/cdn-cgi/access/certs");

        // 1. Save tunnel config with new providers (`ngrok`, `tailscale`, `bore`) + Cloudflare Access settings
        for prov in ["ngrok", "tailscale", "bore"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                        .header(header::HOST, CP_HOST)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(
                            json!({
                                "provider": prov,
                                "hostname": format!("{prov}.example.com"),
                                "cf_access_team_domain": "team.cloudflareaccess.com",
                                "cf_access_aud": "aud-edge-99",
                                "cf_access_jwks_url": jwks_url,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);

            // Workspace auth_mode is still 'none' -> start must be rejected with 422 public_requires_auth
            let start_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/actions/start"))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(start_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                read_json(start_res).await["error"]["code"],
                "public_requires_auth"
            );
        }

        // 2. MCP POST without Cf-Access-Jwt-Assertion -> 401 cf_access_required
        let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
        let no_hdr = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_hdr.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            read_json(no_hdr).await["error"]["data"]["code"],
            "cf_access_required"
        );

        // 3. Valid Cf-Access-Jwt-Assertion signed by our test key passes edge validation -> 200 initialize
        let exp = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64)
            + 3600;
        let mut hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        hdr.kid = Some("cf-key-1".to_string());
        let enc_key = jsonwebtoken::EncodingKey::from_rsa_pem(PRIVATE_PEM.as_bytes()).unwrap();
        let valid_jwt = jsonwebtoken::encode(
            &hdr,
            &json!({
                "iss": "https://team.cloudflareaccess.com",
                "aud": ["aud-edge-99"],
                "email": "ops@example.com",
                "exp": exp,
            }),
            &enc_key,
        )
        .unwrap();

        let ok_res = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(crate::auth::CF_ACCESS_JWT_HEADER, &valid_jwt)
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res.status(), StatusCode::OK);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f19_multi_domain_api_promote_verify_history_and_auto_cors() {
        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let app = control::router(state.clone());

        // 1. Add primary domain + alias domain
        let add1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({ "hostname": "one.test.invalid" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add1.status(), StatusCode::CREATED);
        let d1 = read_json(add1).await;
        assert_eq!(d1["data"]["is_primary"], true);
        let d1_id = d1["data"]["id"].as_str().unwrap().to_string();

        let add2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({ "hostname": "two.test.invalid" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add2.status(), StatusCode::CREATED);
        let d2 = read_json(add2).await;
        assert_eq!(d2["data"]["is_primary"], false);
        let d2_id = d2["data"]["id"].as_str().unwrap().to_string();

        // 2. Auto CORS preflight allows BOTH primary and alias origins, rejects foreign
        let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
        for origin in ["https://one.test.invalid", "https://two.test.invalid"] {
            let pre = mcp_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::OPTIONS)
                        .uri("/mcp")
                        .header("origin", origin)
                        .header("access-control-request-method", "POST")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(pre.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                pre.headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some(origin)
            );
        }
        let foreign = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/mcp")
                    .header("origin", "https://other.test.invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);

        // 3. Promote alias to primary
        let prom = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/domains/{d2_id}/primary"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prom.status(), StatusCode::OK);
        assert_eq!(read_json(prom).await["data"]["is_primary"], true);

        // 4. Verify alias domain -> updates dns_status & records history
        let ver = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains/{d1_id}/verify"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ver.status(), StatusCode::OK);
        let ver_j = read_json(ver).await;
        assert_eq!(ver_j["data"]["dns_status"], "pending");
        assert!(ver_j["data"]["domain"]["last_verified_at"].is_i64());

        // 5. Remove primary domain -> remaining domain auto-promoted and removed origin rejected by CORS
        let del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains/{d2_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let removed_pre = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/mcp")
                    .header("origin", "https://two.test.invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(removed_pre.status(), StatusCode::FORBIDDEN);

        // 6. GET domains & history reflect final state
        let list = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let list_j = read_json(list).await;
        assert_eq!(list_j["data"].as_array().unwrap().len(), 1);
        assert_eq!(list_j["data"][0]["id"], d1_id);
        assert_eq!(list_j["data"][0]["is_primary"], true);

        let hist = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/domains/history"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hist.status(), StatusCode::OK);
        let hist_j = read_json(hist).await;
        assert!(hist_j["data"].as_array().unwrap().len() >= 5);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud_a2_02_tunnel_get_fails_closed_on_corrupt_trusted_proxy_cidrs() {
        let (dir, state, cookie, _csrf) = setup_state();
        let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute(
                    "INSERT INTO tunnel_config (workspace_id, provider, trusted_proxy_cidrs_json, updated_at)
                     VALUES (?1, 'external', '{not-json', 1)
                     ON CONFLICT(workspace_id) DO UPDATE SET trusted_proxy_cidrs_json = '{not-json'",
                    rusqlite::params![ws_id],
                )
                .unwrap();
        }
        let app = control::router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = read_json(res).await;
        assert_eq!(body["error"]["code"], "internal_error");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn t_sh_12_tunnel_start_and_restart_fail_closed_on_auth_db_error() {
        use std::sync::atomic::Ordering;

        let (dir, state, cookie, csrf) = setup_state();
        let ws_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let ws = workspaces::create(
                db.conn(),
                &workspaces::NewWorkspace {
                    slug: "tsh12-tun-ws".into(),
                    title: "TSH12 Tunnel WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-tsh12-tun".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                1,
            )
            .unwrap();
            db.conn()
                .execute("DROP TABLE workspace_auth_methods", [])
                .unwrap();
            ws.id
        };

        let app = control::router(state.clone());
        for action in ["start", "restart"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/tunnel/actions/{action}"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "action={action}"
            );
            let body = read_json(res).await;
            assert_eq!(body["error"]["code"], "db_error", "action={action}");
        }
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            2
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
