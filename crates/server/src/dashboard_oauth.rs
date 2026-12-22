//! OAuth dashboard — single-account linking (F3d: T-3.10).
//!
//! Locked rules (features/accounts-auth.md, docs/control-plane-api.md §4.3):
//! - Single existing account only (`users.id = 1`).
//! - NEVER auto-provision: unregistered `(issuer, subject)` → 403.
//! - Callback is served only by the control plane (`/api/v1/auth/oauth/callback`).
//! - PKCE S256 + `state` + `nonce` are required and single-use (TTL 10 minutes).
//! - `client_secret` is stored encrypted in the `secrets` table (write-only).
//! - Dashboard sessions and MCP tokens remain fully separate.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{
    ApiError, ApiJson, RequestHttps, audit_conn, create_session, json_with_cookie, map_err, now_ms,
    require_csrf, session_cookie, session_from, user_json,
};
use crate::http::SharedState;
use mcp_studio_storage::accounts::{self, DashboardOauthConfig};
use mcp_studio_storage::secrets::{self, SecretOwnerType};

const STATE_TTL_MS: i64 = 10 * 60 * 1000;
const OAUTH_OWNER_ID: &str = "1";
const CLIENT_SECRET_NAME: &str = "client_secret";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OauthFlowMode {
    Link,
    Login,
}

#[derive(Debug, Clone)]
struct PendingOauth {
    mode: OauthFlowMode,
    code_verifier: String,
    nonce: String,
    redirect_uri: String,
    created_at: i64,
}

const MAX_PENDING_OAUTH_STATES: usize = 256;
const MAX_OIDC_RESPONSE_BYTES: usize = 512 * 1024;

/// Short-lived OAuth state store (single-use, TTL 10 minutes, bounded).
#[derive(Default)]
pub struct OauthStateStore {
    entries: HashMap<String, PendingOauth>,
}

impl OauthStateStore {
    fn insert(&mut self, state: String, entry: PendingOauth, now: i64) {
        self.entries
            .retain(|_, v| now.saturating_sub(v.created_at) < STATE_TTL_MS);
        if self.entries.len() >= MAX_PENDING_OAUTH_STATES
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(state, entry);
    }

    fn take(&mut self, state: &str, now: i64) -> Option<PendingOauth> {
        self.entries
            .retain(|_, v| now.saturating_sub(v.created_at) < STATE_TTL_MS);
        self.entries.remove(state)
    }
}

/// Encode bytes to base64url without padding (RFC 7636 PKCE S256).
fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

/// PKCE S256 challenge: `BASE64URL(SHA256(verifier))`.
pub fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = accounts::token_hash(verifier);
    base64url_nopad(&digest)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn valid_http_url(u: &str) -> bool {
    let u = u.trim();
    (u.starts_with("https://") || u.starts_with("http://")) && !u.chars().any(char::is_whitespace)
}

/// Ensure `redirect_uri` does not point to an MCP listener port (callback is control plane only).
fn redirect_targets_mcp_port(redirect_uri: &str, mcp_port: u16) -> bool {
    let rest = redirect_uri
        .strip_prefix("https://")
        .or_else(|| redirect_uri.strip_prefix("http://"))
        .unwrap_or(redirect_uri);
    let authority = rest.split('/').next().unwrap_or("");
    let port_str = authority.rsplit(':').next().unwrap_or("");
    port_str.parse::<u16>().ok() == Some(mcp_port)
}

fn default_redirect_uri(state: &SharedState) -> String {
    format!(
        "http://{}:{}/api/v1/auth/oauth/callback",
        state.control.instance.control_plane_host, state.control.instance.control_plane_port
    )
}

// ---------------------------------------------------------------- handlers

/// `GET /api/v1/account/oauth` — dashboard OAuth config (without secret).
pub async fn account_oauth_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    let (cfg, has_secret, identities) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cfg =
            accounts::get_dashboard_oauth_config(conn.conn()).map_err(|e| map_err(&state, &e))?;
        let has_secret = secrets::has_secret(
            conn.conn(),
            SecretOwnerType::DashboardOauth,
            OAUTH_OWNER_ID,
            CLIENT_SECRET_NAME,
        )
        .unwrap_or(false);
        let identities = accounts::list_oauth_identities(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?;
        (cfg, has_secret, identities)
    };

    let cfg_json = match cfg {
        Some(c) => {
            let scopes: Vec<String> = serde_json::from_str(&c.scopes_json).unwrap_or_default();
            let allowed_domains: Vec<String> =
                serde_json::from_str(&c.allowed_domains_json).unwrap_or_default();
            json!({
                "enabled": c.enabled,
                "issuer": c.issuer,
                "client_id": c.client_id,
                "scopes": scopes,
                "redirect_uri": c.redirect_uri,
                "allow_email_link": c.allow_email_link,
                "allowed_domains": allowed_domains,
                "has_client_secret": has_secret,
                "require_existing_account": true,
            })
        }
        None => json!({
            "enabled": false,
            "issuer": null,
            "client_id": null,
            "scopes": ["openid", "profile", "email"],
            "redirect_uri": default_redirect_uri(&state),
            "allow_email_link": false,
            "allowed_domains": [],
            "has_client_secret": has_secret,
            "require_existing_account": true,
        }),
    };

    let ids_json: Vec<Value> = identities
        .into_iter()
        .map(|i| {
            json!({
                "id": i.id,
                "issuer": i.issuer,
                "subject": i.subject,
                "email": i.email,
                "linked_at": i.linked_at,
                "last_login_at": i.last_login_at,
            })
        })
        .collect();

    Ok(Json(json!({
        "data": {
            "config": cfg_json,
            "identities": ids_json,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct AccountOauthPutBody {
    pub enabled: bool,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub allow_email_link: bool,
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
    /// Write-only: never returned on GET. An empty string clears the secret.
    pub client_secret: Option<String>,
}

/// `PUT /api/v1/account/oauth` — save dashboard OAuth config (secret encrypted).
pub async fn account_oauth_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AccountOauthPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let issuer = body
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let client_id = body
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let redirect_uri = body
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| Some(default_redirect_uri(&state)));

    if let Some(iss) = &issuer
        && !valid_http_url(iss)
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "issuer must be a valid http/https URL",
        ));
    }
    if let Some(ru) = &redirect_uri {
        if !valid_http_url(ru) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "redirect_uri must be a valid http/https URL",
            ));
        }
        let mcp_ports: Vec<u16> = {
            let mut ports: Vec<u16> = state
                .control
                .supervisor
                .list_active()
                .into_iter()
                .map(|(_, p)| p)
                .collect();
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Ok(list) = mcp_studio_storage::workspaces::list(db.conn()) {
                for ws in list {
                    if let Some(p) = ws.preferred_port.and_then(|v| u16::try_from(v).ok())
                        && p != 0
                    {
                        ports.push(p);
                    }
                }
            }
            ports
        };
        if mcp_ports
            .iter()
            .any(|&p| p != 0 && redirect_targets_mcp_port(ru, p))
        {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_redirect_uri",
                "dashboard OAuth callback must target the control plane, not an MCP port",
            ));
        }
    }
    if body.enabled && (issuer.is_none() || client_id.is_none()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "issuer and client_id are required when dashboard OAuth is enabled",
        ));
    }

    let scopes = body
        .scopes
        .unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]);
    let allowed_domains = body.allowed_domains.unwrap_or_default();
    let cfg = DashboardOauthConfig {
        enabled: body.enabled,
        issuer,
        client_id,
        scopes_json: serde_json::to_string(&scopes).unwrap_or_else(|_| "[]".into()),
        redirect_uri,
        allow_email_link: body.allow_email_link,
        allowed_domains_json: serde_json::to_string(&allowed_domains)
            .unwrap_or_else(|_| "[]".into()),
        updated_at: now,
    };

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::upsert_dashboard_oauth_config(conn.conn(), &cfg, now)
            .map_err(|e| map_err(&state, &e))?;

        if let Some(sec) = &body.client_secret {
            if sec.is_empty() {
                secrets::delete_secret(
                    conn.conn(),
                    SecretOwnerType::DashboardOauth,
                    OAUTH_OWNER_ID,
                    CLIENT_SECRET_NAME,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to delete client secret",
                    )
                })?;
            } else {
                let kv = secrets::current_key_version(conn.conn()).map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to read current key_version",
                    )
                })?;
                secrets::put_secret(
                    conn.conn(),
                    &state.runtime.master_key.key,
                    kv,
                    SecretOwnerType::DashboardOauth,
                    OAUTH_OWNER_ID,
                    CLIENT_SECRET_NAME,
                    sec.as_bytes(),
                    now,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to store encrypted client secret",
                    )
                })?;
            }
        }

        let uid = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "account.oauth_config_update",
            now,
        );
    }

    Ok(Json(json!({ "data": { "ok": true } })).into_response())
}

/// `POST /api/v1/account/oauth/link/start` — start linking an OAuth identity to the single account.
pub async fn account_oauth_link_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    start_oauth_flow(&state, OauthFlowMode::Link, now).await
}

/// `DELETE /api/v1/account/oauth/link` — remove all OAuth identity links.
pub async fn account_oauth_link_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let n = accounts::unlink_oauth_identities(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?;
        let uid = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "account.oauth_unlinked",
            now,
        );
        n
    };
    Ok(Json(json!({ "data": { "removed": removed } })).into_response())
}

/// `POST /api/v1/auth/oauth/start` — start dashboard OAuth login (only if the account exists).
pub async fn auth_oauth_start(State(state): State<SharedState>) -> Result<Response, ApiError> {
    let now = now_ms();
    let has_user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::count_users(conn.conn()).map_err(|e| map_err(&state, &e))? >= 1
    };
    if !has_user {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_required",
            "local account not created yet; OAuth does not create a new account",
        ));
    }
    start_oauth_flow(&state, OauthFlowMode::Login, now).await
}

async fn start_oauth_flow(
    state: &SharedState,
    mode: OauthFlowMode,
    now: i64,
) -> Result<Response, ApiError> {
    let cfg = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::get_dashboard_oauth_config(conn.conn()).map_err(|e| map_err(state, &e))?
    }
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "oauth_not_configured",
            "dashboard OAuth not configured",
        )
    })?;

    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "oauth_disabled",
            "dashboard OAuth not enabled",
        ));
    }
    let issuer = cfg.issuer.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "oauth_not_configured",
            "OAuth issuer not set",
        )
    })?;
    let client_id = cfg.client_id.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "oauth_not_configured",
            "OAuth client_id not set",
        )
    })?;
    let redirect_uri = cfg
        .redirect_uri
        .unwrap_or_else(|| default_redirect_uri(state));

    let policy = state.runtime.ssrf_policy();
    let disc = discover_oidc(&issuer, policy).await?;
    let scopes: Vec<String> = serde_json::from_str(&cfg.scopes_json)
        .unwrap_or_else(|_| vec!["openid".into(), "profile".into(), "email".into()]);
    let scope_str = scopes.join(" ");

    let oauth_state = accounts::new_token();
    let code_verifier = accounts::new_token();
    let nonce = accounts::new_id();
    let challenge = pkce_challenge_s256(&code_verifier);

    {
        let mut store = mcp_studio_core::lock(&state.control.oauth_states);
        store.insert(
            oauth_state.clone(),
            PendingOauth {
                mode,
                code_verifier,
                nonce: nonce.clone(),
                redirect_uri: redirect_uri.clone(),
                created_at: now,
            },
            now,
        );
    }

    let sep = if disc.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let authorization_url = format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        disc.authorization_endpoint,
        percent_encode(&client_id),
        percent_encode(&redirect_uri),
        percent_encode(&scope_str),
        percent_encode(&oauth_state),
        percent_encode(&nonce),
        percent_encode(&challenge),
    );

    Ok(Json(json!({
        "data": {
            "authorization_url": authorization_url,
            "state": oauth_state,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /api/v1/auth/oauth/callback` — served by the control plane only.
pub(crate) async fn auth_oauth_callback(
    State(state): State<SharedState>,
    axum::extract::Extension(RequestHttps(is_https)): axum::extract::Extension<RequestHttps>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    if q.error.is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "oauth_provider_error",
            "OAuth provider rejected authentication",
        ));
    }
    let state_param = q.state.as_deref().unwrap_or("").trim();
    let code = q.code.as_deref().unwrap_or("").trim();
    if state_param.is_empty() || code.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_callback",
            "state and code parameters are required",
        ));
    }

    let pending = {
        let mut store = mcp_studio_core::lock(&state.control.oauth_states);
        store.take(state_param, now)
    }
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "invalid or expired OAuth state",
        )
    })?;

    // Link mode requires an active dashboard session on the single account.
    let link_user_id = if pending.mode == OauthFlowMode::Link {
        let (_, auth) = session_from(&state, &headers, now)?;
        Some(auth.user_id)
    } else {
        None
    };

    let (cfg, client_secret) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cfg = accounts::get_dashboard_oauth_config(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "oauth_not_configured",
                    "dashboard OAuth not configured",
                )
            })?;
        let sec = match secrets::get_secret(
            conn.conn(),
            &state.runtime.master_key.key,
            SecretOwnerType::DashboardOauth,
            OAUTH_OWNER_ID,
            CLIENT_SECRET_NAME,
        ) {
            Ok(Some(z)) => Some(String::from_utf8(z.to_vec()).map_err(|_| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "stored dashboard OAuth client secret is not valid UTF-8",
                    &[],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "stored dashboard OAuth client secret is not valid UTF-8",
                )
            })?),
            Ok(None) => None,
            Err(e) => {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to read dashboard OAuth client secret",
                    &[crate::logging::field("error", &e.to_string())],
                );
                return Err(ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to read dashboard OAuth client secret",
                ));
            }
        };
        (cfg, sec)
    };

    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "oauth_disabled",
            "dashboard OAuth not enabled",
        ));
    }
    let issuer = cfg.issuer.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "oauth_not_configured",
            "OAuth issuer not set",
        )
    })?;
    let client_id = cfg.client_id.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "oauth_not_configured",
            "OAuth client_id not set",
        )
    })?;

    let policy = state.runtime.ssrf_policy();
    let disc = discover_oidc(&issuer, policy).await?;
    let id_token = match exchange_code_for_id_token(
        &disc.token_endpoint,
        code,
        &pending.code_verifier,
        &pending.redirect_uri,
        &client_id,
        client_secret.as_deref(),
        policy,
    )
    .await
    {
        Ok(tok) => tok,
        Err((api_err, detail)) => {
            state.control.logger.warn(
                "dashboard OAuth token exchange failed",
                &[crate::logging::field("error", &detail)],
            );
            return Err(api_err);
        }
    };

    let jwks = fetch_jwks(&disc.jwks_uri, policy).await?;
    let claims = verify_id_token(&id_token, &issuer, &client_id, &pending.nonce, &jwks, now)?;

    match pending.mode {
        OauthFlowMode::Link => {
            let uid = link_user_id.unwrap_or(1);
            let linked = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                let id = accounts::link_oauth_identity(
                    conn.conn(),
                    uid,
                    &issuer,
                    &claims.sub,
                    claims.email.as_deref(),
                    now,
                )
                .map_err(|e| map_err(&state, &e))?;
                let uid_s = uid.to_string();
                audit_conn(
                    &state.control.logger,
                    conn.conn(),
                    "user",
                    Some(&uid_s),
                    "account.oauth_linked",
                    now,
                );
                id
            };
            Ok(Json(json!({
                "data": {
                    "linked": true,
                    "identity": {
                        "id": linked.id,
                        "issuer": linked.issuer,
                        "subject": linked.subject,
                        "email": linked.email,
                    }
                }
            }))
            .into_response())
        }
        OauthFlowMode::Login => {
            // NEVER auto-provision: the account must exist AND `(issuer, subject)` must be linked.
            let (user, identity_id) = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                let Some(user) =
                    accounts::get_user(conn.conn()).map_err(|e| map_err(&state, &e))?
                else {
                    audit_conn(
                        &state.control.logger,
                        conn.conn(),
                        "oauth",
                        Some(&claims.sub),
                        "auth.oauth_rejected_no_account",
                        now,
                    );
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "oauth_account_not_linked",
                        "local account unavailable; OAuth does not create a new account",
                    ));
                };
                let Some(ident) = accounts::find_oauth_identity(conn.conn(), &issuer, &claims.sub)
                    .map_err(|e| map_err(&state, &e))?
                else {
                    audit_conn(
                        &state.control.logger,
                        conn.conn(),
                        "oauth",
                        Some(&claims.sub),
                        "auth.oauth_rejected_unlinked",
                        now,
                    );
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "oauth_account_not_linked",
                        "OAuth identity not linked to a registered dashboard account",
                    ));
                };
                if ident.user_id != user.id {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "oauth_account_not_linked",
                        "OAuth identity does not match the registered account",
                    ));
                }
                accounts::touch_oauth_login(conn.conn(), &ident.id, now)
                    .map_err(|e| map_err(&state, &e))?;
                let uid_s = user.id.to_string();
                audit_conn(
                    &state.control.logger,
                    conn.conn(),
                    "oauth",
                    Some(&uid_s),
                    "auth.oauth_login",
                    now,
                );
                (user, ident.id)
            };

            let (token, csrf) = create_session(&state, user.id, &headers, now)?;
            Ok(json_with_cookie(
                StatusCode::OK,
                json!({
                    "data": {
                        "user": user_json(&user),
                        "csrf_token": csrf,
                        "identity_id": identity_id,
                    }
                }),
                Some(session_cookie(&token, is_https)),
            ))
        }
    }
}

// ---------------------------------------------------------------- OIDC HTTP + JWT

struct OidcDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

async fn discover_oidc(
    issuer: &str,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<OidcDiscovery, ApiError> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let body = http_get_json(url, policy).await?;
    let authorization_endpoint = body
        .get("authorization_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oidc_discovery_failed",
                "OIDC discovery does not contain authorization_endpoint",
            )
        })?
        .to_string();
    let token_endpoint = body
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oidc_discovery_failed",
                "OIDC discovery does not contain token_endpoint",
            )
        })?
        .to_string();
    let jwks_uri = body
        .get("jwks_uri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oidc_discovery_failed",
                "OIDC discovery does not contain jwks_uri",
            )
        })?
        .to_string();
    Ok(OidcDiscovery {
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
    })
}

async fn exchange_code_for_id_token(
    token_endpoint: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    client_id: &str,
    client_secret: Option<&str>,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<String, (ApiError, String)> {
    let url = token_endpoint.to_string();
    let mut form = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&redirect_uri={}&client_id={}",
        percent_encode(code),
        percent_encode(code_verifier),
        percent_encode(redirect_uri),
        percent_encode(client_id),
    );
    if let Some(sec) = client_secret
        && !sec.is_empty()
    {
        form.push_str("&client_secret=");
        form.push_str(&percent_encode(sec));
    }

    let body: Value = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let text = crate::outbound::http_post_form_text(
            &url,
            &form,
            std::time::Duration::from_secs(5),
            MAX_OIDC_RESPONSE_BYTES,
            policy,
        )
        .map_err(|e| format!("OAuth token exchange failed: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("token response is not JSON: {e}"))
    })
    .await
    .map_err(|e| {
        (
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oauth_exchange_failed",
                "token exchange worker failed",
            ),
            format!("token exchange worker join error: {e}"),
        )
    })?
    .map_err(|detail| {
        (
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "oauth_exchange_failed",
                "OAuth code-to-token exchange failed",
            ),
            detail,
        )
    })?;

    body.get("id_token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            (
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "oauth_missing_id_token",
                    "provider token response does not contain id_token",
                ),
                "provider token response does not contain id_token".to_string(),
            )
        })
}

async fn fetch_jwks(
    jwks_uri: &str,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<jsonwebtoken::jwk::JwkSet, ApiError> {
    let v = http_get_json(jwks_uri.to_string(), policy).await?;
    serde_json::from_value(v).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_jwks_invalid",
            "invalid provider JWKS",
        )
    })
}

async fn http_get_json(
    url: String,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<Value, ApiError> {
    tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let (_status, text) = crate::outbound::http_get_text(
            &url,
            std::time::Duration::from_secs(5),
            MAX_OIDC_RESPONSE_BYTES,
            policy,
        )
        .map_err(|e| format!("OIDC request failed: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("OIDC response is not JSON: {e}"))
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_http_failed",
            "OIDC HTTP worker failed",
        )
    })?
    .map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "oidc_http_failed",
            "communication with the provider OIDC endpoint failed",
        )
    })
}

struct VerifiedIdClaims {
    sub: String,
    email: Option<String>,
}

fn constant_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_id_token(
    id_token: &str,
    issuer: &str,
    client_id: &str,
    expected_nonce: &str,
    jwks: &jsonwebtoken::jwk::JwkSet,
    now: i64,
) -> Result<VerifiedIdClaims, ApiError> {
    use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};

    let header = decode_header(id_token).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_id_token",
            "invalid id_token header",
        )
    })?;
    let jwk = jwks
        .keys
        .iter()
        .find(|k| match (&header.kid, &k.common.key_id) {
            (Some(kid), Some(id)) => kid == id,
            _ => true,
        })
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_id_token",
                "JWKS does not contain the id_token kid",
            )
        })?;
    let alg = crate::auth::validate_asymmetric_jwt_alg(header.alg, jwk)
        .map_err(|msg| ApiError::new(StatusCode::UNAUTHORIZED, "invalid_id_token", msg))?;
    let dec = DecodingKey::from_jwk(jwk).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_id_token",
            "invalid JWKS key",
        )
    })?;

    let mut validation = Validation::new(alg);
    validation.validate_nbf = true;
    validation.leeway = 60;
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id]);

    let data = decode::<Value>(id_token, &dec, &validation).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_id_token",
            "id_token signature/claim verification failed",
        )
    })?;
    let claims = &data.claims;

    match claims.get("exp").and_then(|v| v.as_i64()) {
        Some(exp) if exp * 1000 >= now - 60_000 => {}
        _ => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_id_token",
                "id_token expired or missing exp",
            ));
        }
    }

    let nonce = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
    if nonce.is_empty() || !constant_eq_bytes(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_nonce",
            "id_token nonce does not match",
        ));
    }

    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_id_token",
                "id_token does not contain sub",
            )
        })?
        .to_string();
    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Ok(VerifiedIdClaims { sub, email })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use axum::routing::{get, post};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::Config;
    use crate::control;
    use crate::http::{self, SharedState};
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    // RSA 2048 fixture (test-only) — same as auth.rs for OIDC signature tests.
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

    const JWKS_JSON: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"test-key-1","n":"qM-CUGYzLyqFGSu3A8IGSp_HCrOapxa550y2B8oqaqvNtmBeyM3iUjCaDfQ0j61CsCmD856tBCQiLDbu4bmtCzaBVbZO1iNRuoXaafucaIMqdU11sb7CgM1ub6Okil2iynJnxtp_7gLvlaf5ETZzMoQYsWIsy1NGH47aZ7roHBlMXYREHf0eR_yTIbIL4JurDUZnWYZMgS8SgOsFQq5evjZudr36wjdfmlpnj1KxCV4e18vUn2TU9I9ux-EzoliEuUt5GXld9EYUP7yTyJ7hjhIg5CWSgWtbi-MRuC3Qa5V3mK8I8P6HwBt_bqRPZQ9uyEjqo9cmV32Ay-Ovr53IxQ","e":"AQAB"}]}"#;

    const CP_HOST: &str = "127.0.0.1:8787";

    fn test_state() -> SharedState {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-dashoauth-{}-{n}-{}",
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
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        http::build_state(
            &cfg,
            &dir.to_string_lossy(),
            rt,
            Some("setup-tok-1"),
            logger,
        )
    }

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn extract_cookie(res: &Response) -> Option<String> {
        res.headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(str::to_string)
    }

    fn extract_query_param(url: &str, key: &str) -> Option<String> {
        let query = url.split('?').nth(1)?;
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix(&format!("{key}=")) {
                return Some(v.to_string());
            }
        }
        None
    }

    fn sign_id_token(issuer: &str, client_id: &str, sub: &str, nonce: &str) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let exp = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64)
            + 300;
        let claims = json!({
            "iss": issuer,
            "aud": client_id,
            "sub": sub,
            "email": "op@example.com",
            "nonce": nonce,
            "exp": exp,
        });
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("test-key-1".to_string());
        let key = EncodingKey::from_rsa_pem(PRIVATE_PEM.as_bytes()).unwrap();
        encode(&h, &claims, &key).unwrap()
    }

    async fn spawn_mock_oidc(sub: &'static str, next_nonce: Arc<Mutex<String>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let iss_disc = issuer.clone();
        let iss_tok = issuer.clone();

        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = iss_disc.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async move {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        JWKS_JSON,
                    )
                }),
            )
            .route(
                "/token",
                // Drain incoming POST bytes before responding to mitigate macOS/BSD RST on unread sockets.
                post(move |_body: axum::body::Bytes| {
                    let iss = iss_tok.clone();
                    let nonce_slot = next_nonce.clone();
                    async move {
                        let nonce = nonce_slot.lock().unwrap().clone();
                        let id_token = sign_id_token(&iss, "studio-dash", sub, &nonce);
                        Json(json!({ "id_token": id_token, "token_type": "Bearer" }))
                    }
                }),
            );

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        issuer
    }

    #[test]
    fn pkce_s256_matches_rfc7636() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_challenge_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oauth_dashboard_end_to_end_without_auto_provision() {
        let state = test_state();
        state.runtime.set_allow_private_dev(true);
        let app = control::router(state.clone());
        let nonce_slot = Arc::new(Mutex::new(String::new()));
        let issuer = spawn_mock_oidc("oidc-user-42", nonce_slot.clone()).await;

        // 1. Before a local account exists → start OAuth login rejected 403 setup_required
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/oauth/start")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_json(res).await["error"]["code"], "setup_required");

        // 2. Create the single account via setup (get cookie + csrf)
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header(header::HOST, CP_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-setup-token", "setup-tok-1")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "display_name": "Operator",
                    "password": "password-kobar-strong-2026"
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                55555,
            ))));
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let cookie = extract_cookie(&res).unwrap();
        let csrf = read_json(res).await["data"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. Redirect URI pointing to a workspace MCP port (9845) rejected
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
            mcp_studio_storage::workspaces::update(
                db.conn(),
                crate::auth::default_workspace(),
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    preferred_port: Some(Some(9845)),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
        }
        let bad_redirect = format!("http://{}:{}/api/v1/auth/oauth/callback", "127.0.0.1", 9845);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/account/oauth")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "enabled": true,
                            "issuer": issuer,
                            "client_id": "studio-dash",
                            "redirect_uri": bad_redirect,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(res).await["error"]["code"],
            "invalid_redirect_uri"
        );

        // 4. Save valid OAuth config + client_secret (write-only)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/account/oauth")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "enabled": true,
                            "issuer": issuer,
                            "client_id": "studio-dash",
                            "client_secret": "super-secret-oauth-val",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // GET never leaks the plaintext client_secret
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/account/oauth")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = read_json(res).await;
        assert_eq!(body["data"]["config"]["has_client_secret"], true);
        assert_eq!(body["data"]["config"]["require_existing_account"], true);
        assert!(!body.to_string().contains("super-secret-oauth-val"));

        // 5. OAuth login when the identity is NOT yet linked → 403, no auto-provision
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/oauth/start")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let start_body = read_json(res).await;
        let auth_url = start_body["data"]["authorization_url"].as_str().unwrap();
        let oauth_state = start_body["data"]["state"].as_str().unwrap();
        *nonce_slot.lock().unwrap() = extract_query_param(auth_url, "nonce").unwrap();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/auth/oauth/callback?code=code-1&state={oauth_state}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = read_json(res).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "unexpected status: {body}");
        assert_eq!(body["error"]["code"], "oauth_account_not_linked");
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            assert_eq!(accounts::count_users(conn.conn()).unwrap(), 1);
        }

        // 6. Link the OAuth identity via an active dashboard session
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/account/oauth/link/start")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let link_body = read_json(res).await;
        let link_url = link_body["data"]["authorization_url"].as_str().unwrap();
        let link_state = link_body["data"]["state"].as_str().unwrap();
        *nonce_slot.lock().unwrap() = extract_query_param(link_url, "nonce").unwrap();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/auth/oauth/callback?code=code-link&state={link_state}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let linked_json = read_json(res).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "link callback failed: {linked_json}"
        );
        assert_eq!(linked_json["data"]["linked"], true);
        assert_eq!(linked_json["data"]["identity"]["subject"], "oidc-user-42");

        // 7. OAuth login after linking → 200 + new dashboard session cookie
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/oauth/start")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let login_body = read_json(res).await;
        let login_url = login_body["data"]["authorization_url"].as_str().unwrap();
        let login_state = login_body["data"]["state"].as_str().unwrap();
        *nonce_slot.lock().unwrap() = extract_query_param(login_url, "nonce").unwrap();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/auth/oauth/callback?code=code-login&state={login_state}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let oauth_cookie = extract_cookie(&res);
        let login_res_json = read_json(res).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "login callback failed: {login_res_json}"
        );
        let oauth_cookie = oauth_cookie.unwrap();
        assert_eq!(login_res_json["data"]["user"]["username"], "operator");

        // Verify the dashboard session from OAuth works on /api/v1/auth/me
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/me")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &oauth_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 8. Unlink OAuth
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/account/oauth/link")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_json(res).await["data"]["removed"], 1);

        // 9. OAuth callback on the MCP listener rejected 404 (control plane only)
        let mcp_app = http::mcp_router(state.max_body).with_state(state);
        let res = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/oauth/callback?code=x&state=y")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
