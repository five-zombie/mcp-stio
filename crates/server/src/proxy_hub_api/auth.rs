//! Proxy edge auth methods, bearer tokens, and OAuth/DCR management endpoints.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::proxy_hub;
use mcp_studio_storage::proxy_hub::{
    self as repo, ProxyAuthMethod, ProxyHubError, ProxyInstancePatch, ProxyOAuthConfig,
};

use super::{audit_proxy, default_true, ensure_proxy, err_resp, map_repo_err, parse_optional_json};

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
