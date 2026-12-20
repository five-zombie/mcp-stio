//! OAuth 2.1 Authorization endpoint (`GET /oauth/authorize`) and dashboard consent flow.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::dcr::valid_redirect_uri;
use super::helpers::{
    AUTH_CODE_TTL_MS, ClientLookupError, callback_url, consent_redirect_response, html_error,
    missing_dashboard_origin_response, now_ms, record_oauth_db_error, resolve_dashboard_origin,
    valid_pkce_param, validate_target_resource,
};
use super::metadata::{supported_scopes, workspace_oauth_enabled};
use super::proxy::{
    proxy_builtin_oauth_enabled, validate_proxy_authorize_client, validate_proxy_resource,
};
use crate::control::{ApiError, ApiJson, require_csrf, session_from};
use crate::http::{AppState, SharedState, resource_base};
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::proxy_hub as proxy_repo;

// ---------------------------------------------------------------- Authorization and dashboard consent

#[derive(Deserialize, Default)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

fn validate_authorize_client(
    state: &AppState,
    workspace_id: &str,
    client_id: &str,
    redirect_uri: &str,
) -> Result<(String, Vec<String>), ClientLookupError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let dcr = repo::get_dynamic_client(conn.conn(), workspace_id, client_id).map_err(|e| {
        let _msg = record_oauth_db_error(
            state,
            "failed to load OAuth dynamic client",
            "workspace_id",
            workspace_id,
            e,
        );
        ClientLookupError::Db
    })?;
    if let Some(dcr) = dcr {
        if !dcr.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err(ClientLookupError::Invalid(
                "redirect_uri is not registered for this client_id",
            ));
        }
        let label = if dcr.client_name.trim().is_empty() {
            dcr.client_id
        } else {
            dcr.client_name
        };
        return Ok((label, dcr.scopes));
    }

    let cfg = repo::get_oauth_config(conn.conn(), workspace_id).map_err(|e| {
        let _msg = record_oauth_db_error(
            state,
            "failed to load workspace OAuth config for client validation",
            "workspace_id",
            workspace_id,
            e,
        );
        ClientLookupError::Db
    })?;
    if let Some(cfg) = cfg
        && cfg.client_id.as_deref() == Some(client_id)
    {
        if !valid_redirect_uri(redirect_uri) {
            return Err(ClientLookupError::Invalid(
                "redirect_uri must use https:// or http:// loopback",
            ));
        }
        return Ok((client_id.to_string(), cfg.scopes));
    }

    Err(ClientLookupError::Invalid(
        "unknown client_id for this workspace",
    ))
}

pub struct PendingConsent {
    pub(super) is_proxy: bool,
    pub(super) workspace_id: String,
    pub(super) workspace_title: String,
    pub(super) client_label: String,
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) scopes: Vec<String>,
    pub(super) state: String,
    pub(super) challenge: String,
    pub(super) resource: String,
    pub(super) expires_at: i64,
}

/// Only the browser visits the dashboard. The connector continues to use
/// the public workspace origin for discovery, registration and token exchange.
pub async fn authorize_get(
    State(state): State<SharedState>,
    workspace_id: String,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    match workspace_oauth_enabled(&state, &workspace_id) {
        Ok(true) => {}
        Ok(false) => {
            return html_error(
                StatusCode::FORBIDDEN,
                "OAuth Disabled",
                "OAuth authentication is not enabled on this workspace.",
            );
        }
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server Error",
                "Unable to load OAuth configuration.",
            );
        }
    }

    let response_type = q.response_type.as_deref().unwrap_or("").trim();
    let client_id = q.client_id.as_deref().unwrap_or("").trim();
    let redirect_uri = q.redirect_uri.as_deref().unwrap_or("").trim();
    let oauth_state = q.state.as_deref().unwrap_or("").trim();
    let code_challenge = q.code_challenge.as_deref().unwrap_or("").trim();
    let code_challenge_method = q
        .code_challenge_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("S256");

    if response_type != "code" {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Invalid OAuth Request",
            "response_type must be 'code'.",
        );
    }
    if client_id.is_empty() || redirect_uri.is_empty() {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Invalid OAuth Request",
            "client_id and redirect_uri are required.",
        );
    }
    if code_challenge.is_empty() || code_challenge_method != "S256" {
        return html_error(
            StatusCode::BAD_REQUEST,
            "PKCE S256 Required",
            "code_challenge with code_challenge_method=S256 is required by OAuth 2.1.",
        );
    }
    if !valid_pkce_param(code_challenge) {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Invalid PKCE Challenge",
            "code_challenge must be 43..=128 unreserved characters (RFC 7636).",
        );
    }

    let (client_label, client_scopes) =
        match validate_authorize_client(&state, &workspace_id, client_id, redirect_uri) {
            Ok(v) => v,
            Err(ClientLookupError::Invalid(msg)) => {
                return html_error(StatusCode::BAD_REQUEST, "Unauthorized Client", msg);
            }
            Err(ClientLookupError::Db) => {
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server Error",
                    "Unable to validate OAuth client.",
                );
            }
        };

    let ws_title = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        match mcp_studio_storage::workspaces::get(conn.conn(), &workspace_id) {
            Ok(Some(w)) => w.title,
            Ok(None) => workspace_id.clone(),
            Err(e) => {
                record_oauth_db_error(
                    &state,
                    "failed to load workspace title for OAuth consent",
                    "workspace_id",
                    &workspace_id,
                    e,
                );
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server Error",
                    "Unable to load workspace metadata.",
                );
            }
        }
    };

    let allowed = if client_scopes.is_empty() {
        match supported_scopes(&state, &workspace_id) {
            Ok(s) => s,
            Err(_) => {
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server Error",
                    "Unable to load OAuth configuration.",
                );
            }
        }
    } else {
        client_scopes
    };
    let scopes: Vec<String> = match q.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw.split_whitespace().map(str::to_owned).collect(),
        _ => allowed.clone(),
    };
    if scopes.iter().any(|s| !allowed.contains(s)) {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Invalid Scope",
            "A requested scope is not registered for this client.",
        );
    }
    let expected_resource = match resource_base(&state, &workspace_id) {
        Ok(base) => format!("{base}/mcp"),
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server Error",
                "Unable to load OAuth configuration.",
            );
        }
    };
    let resource = match q.resource.as_deref() {
        Some(raw) => match validate_target_resource(raw, &expected_resource) {
            Ok(canon) => canon,
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Invalid Resource", msg),
        },
        None => expected_resource,
    };
    let now = now_ms();
    let remembered = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        match repo::find_remembered_consent(
            conn.conn(),
            "workspace",
            &workspace_id,
            client_id,
            redirect_uri,
            &resource,
        ) {
            Ok(v) => v,
            Err(e) => {
                record_oauth_db_error(
                    &state,
                    "failed to load remembered workspace OAuth consent",
                    "workspace_id",
                    &workspace_id,
                    e,
                );
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server Error",
                    "Unable to load OAuth consent state.",
                );
            }
        }
    };
    if let Some(rem) = remembered
        && scopes.iter().all(|s| rem.scopes.contains(s))
    {
        let code = accounts::new_token();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if repo::store_auth_code(
            conn.conn(),
            &repo::NewAuthCode {
                raw_code: &code,
                workspace_id: &workspace_id,
                client_id,
                user_id: rem.user_id,
                redirect_uri,
                code_challenge,
                code_challenge_method: "S256",
                scopes: &scopes,
                resource: Some(&resource),
                single_session: rem.single_session,
                expires_at: now + AUTH_CODE_TTL_MS,
                now,
                pepper: &state.runtime.token_pepper,
            },
        )
        .is_err()
        {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authorization Error",
                "Could not save authorization.",
            );
        }
        if let Err(e) = accounts::insert_audit(
            conn.conn(),
            "user",
            Some(&rem.user_id.to_string()),
            "oauth.authorized_remembered",
            Some("workspace"),
            Some(&workspace_id),
            None,
            &json!({
                "client_id": client_id,
                "scopes": scopes,
                "single_session": rem.single_session,
                "remembered": true,
            })
            .to_string(),
            now,
        ) {
            state.control.logger.error(
                "OAuth remembered consent audit failed",
                &[
                    crate::logging::field("workspace_id", &workspace_id),
                    crate::logging::field("detail", &e.to_string()),
                ],
            );
        }
        let url = callback_url(redirect_uri, &[("code", &code), ("state", oauth_state)]);
        return (
            StatusCode::SEE_OTHER,
            [("location", url.as_str()), ("cache-control", "no-store")],
        )
            .into_response();
    }
    let Some(origin) = resolve_dashboard_origin(&state) else {
        return missing_dashboard_origin_response();
    };
    let id = accounts::new_token();
    {
        let mut pending = mcp_studio_core::lock(&state.control.oauth_consents);
        pending.retain(|_, p| p.expires_at > now);
        if pending.len() >= 256 {
            return html_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too Many Requests",
                "Try again when pending approvals have expired.",
            );
        }
        pending.insert(
            id.clone(),
            PendingConsent {
                is_proxy: false,
                workspace_id,
                workspace_title: ws_title,
                client_label,
                client_id: client_id.to_owned(),
                redirect_uri: redirect_uri.to_owned(),
                scopes,
                state: oauth_state.to_owned(),
                challenge: code_challenge.to_owned(),
                resource,
                expires_at: now + AUTH_CODE_TTL_MS,
            },
        );
    }
    consent_redirect_response(&origin, &id)
}

fn expired_consent() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "expired_request",
        "This request has expired or was already completed. Reconnect the MCP client.",
    )
}

pub async fn consent_details(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let pending = mcp_studio_core::lock(&state.control.oauth_consents);
    let p = pending
        .get(&id)
        .filter(|p| p.expires_at > now)
        .ok_or_else(expired_consent)?;
    Ok(Json(json!({"data": {
        "workspace": p.workspace_title, "client": p.client_label, "client_id": p.client_id,
        "redirect_uri": p.redirect_uri, "scopes": p.scopes
    }})))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentAction {
    Allow,
    Deny,
}

#[derive(Deserialize)]
pub struct ConsentDecision {
    pub(super) action: ConsentAction,
    #[serde(default)]
    pub(super) single_session: bool,
    #[serde(default)]
    pub(super) remember: bool,
}

pub async fn decide_consent(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(decision): ApiJson<ConsentDecision>,
) -> Result<Json<Value>, ApiError> {
    let now = now_ms();
    let (_, session) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &session)?;
    let p = mcp_studio_core::lock(&state.control.oauth_consents)
        .remove(&id)
        .filter(|p| p.expires_at > now)
        .ok_or_else(expired_consent)?;

    if p.is_proxy {
        if !proxy_builtin_oauth_enabled(&state, &p.workspace_id) {
            return Err(expired_consent());
        }
        validate_proxy_authorize_client(&state, &p.workspace_id, &p.client_id, &p.redirect_uri)
            .map_err(|e| match e {
                ClientLookupError::Invalid(_) => expired_consent(),
                ClientLookupError::Db => ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "database error",
                ),
            })?;
        if matches!(decision.action, ConsentAction::Deny) {
            let url = callback_url(
                &p.redirect_uri,
                &[("error", "access_denied"), ("state", &p.state)],
            );
            return Ok(Json(json!({"data": {"redirect_uri": url}})));
        }
        let base = crate::proxy_hub::proxy_resource_base(&state, &p.workspace_id);
        if validate_proxy_resource(&p.resource, &base).is_err() {
            return Err(expired_consent());
        }
        let code = accounts::new_token();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        proxy_repo::store_auth_code(
            conn.conn(),
            &repo::NewAuthCode {
                raw_code: &code,
                workspace_id: &p.workspace_id,
                client_id: &p.client_id,
                user_id: session.user_id,
                redirect_uri: &p.redirect_uri,
                code_challenge: &p.challenge,
                code_challenge_method: "S256",
                scopes: &[],
                resource: Some(&p.resource),
                single_session: decision.single_session,
                expires_at: now + AUTH_CODE_TTL_MS,
                now,
                pepper: &state.runtime.token_pepper,
            },
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Could not save authorization.",
            )
        })?;
        if decision.remember {
            repo::upsert_remembered_consent(
                conn.conn(),
                &repo::UpsertRememberedConsent {
                    target_kind: "proxy",
                    target_id: &p.workspace_id,
                    user_id: session.user_id,
                    client_id: &p.client_id,
                    redirect_uri: &p.redirect_uri,
                    resource: &p.resource,
                    scopes: &[],
                    single_session: decision.single_session,
                    now,
                },
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Could not save remembered authorization.",
                )
            })?;
        }
        accounts::insert_audit(
            conn.conn(),
            "user",
            Some(&session.user_id.to_string()),
            "proxy.oauth.authorized",
            Some("proxy_instance"),
            Some(&p.workspace_id),
            None,
            &json!({
                "client_id": p.client_id,
                "single_session": decision.single_session,
                "remember": decision.remember,
            })
            .to_string(),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Could not save authorization audit record.",
            )
        })?;
        let url = callback_url(&p.redirect_uri, &[("code", &code), ("state", &p.state)]);
        return Ok(Json(json!({"data": {"redirect_uri": url}})));
    }

    match workspace_oauth_enabled(&state, &p.workspace_id) {
        Ok(true) => {}
        Ok(false) => return Err(expired_consent()),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            ));
        }
    }
    let (_, client_scopes) =
        validate_authorize_client(&state, &p.workspace_id, &p.client_id, &p.redirect_uri).map_err(
            |e| match e {
                ClientLookupError::Invalid(_) => expired_consent(),
                ClientLookupError::Db => ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "database error",
                ),
            },
        )?;
    if matches!(decision.action, ConsentAction::Deny) {
        state.control.logger.info(
            "oauth consent denied",
            &[
                crate::logging::field("workspace_id", &p.workspace_id),
                crate::logging::field("client_id", &p.client_id),
            ],
        );
        let url = callback_url(
            &p.redirect_uri,
            &[("error", "access_denied"), ("state", &p.state)],
        );
        return Ok(Json(json!({"data": {"redirect_uri": url}})));
    }
    let current_scopes = supported_scopes(&state, &p.workspace_id).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "database error",
        )
    })?;
    let expected_resource = match resource_base(&state, &p.workspace_id) {
        Ok(base) => format!("{base}/mcp"),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            ));
        }
    };
    if p.scopes.iter().any(|s| {
        !current_scopes.contains(s) || (!client_scopes.is_empty() && !client_scopes.contains(s))
    }) || validate_target_resource(&p.resource, &expected_resource).is_err()
    {
        return Err(expired_consent());
    }
    let code = accounts::new_token();
    let conn = mcp_studio_core::lock(&state.runtime.db);
    repo::store_auth_code(
        conn.conn(),
        &repo::NewAuthCode {
            raw_code: &code,
            workspace_id: &p.workspace_id,
            client_id: &p.client_id,
            user_id: session.user_id,
            redirect_uri: &p.redirect_uri,
            code_challenge: &p.challenge,
            code_challenge_method: "S256",
            scopes: &p.scopes,
            resource: Some(&p.resource),
            single_session: decision.single_session,
            expires_at: now + AUTH_CODE_TTL_MS,
            now,
            pepper: &state.runtime.token_pepper,
        },
    )
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Could not save authorization.",
        )
    })?;
    if decision.remember {
        repo::upsert_remembered_consent(
            conn.conn(),
            &repo::UpsertRememberedConsent {
                target_kind: "workspace",
                target_id: &p.workspace_id,
                user_id: session.user_id,
                client_id: &p.client_id,
                redirect_uri: &p.redirect_uri,
                resource: &p.resource,
                scopes: &p.scopes,
                single_session: decision.single_session,
                now,
            },
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Could not save remembered authorization.",
            )
        })?;
    }
    if let Err(e) = accounts::insert_audit(
        conn.conn(),
        "user",
        Some(&session.user_id.to_string()),
        "oauth.authorized",
        Some("workspace"),
        Some(&p.workspace_id),
        None,
        &json!({
            "client_id": p.client_id,
            "scopes": p.scopes,
            "single_session": decision.single_session,
            "remember": decision.remember,
        })
        .to_string(),
        now,
    ) {
        state.control.logger.error(
            "OAuth consent audit failed",
            &[
                crate::logging::field("workspace_id", &p.workspace_id),
                crate::logging::field("detail", &e.to_string()),
            ],
        );
    }
    state.control.logger.debug(
        "oauth consent approved",
        &[
            crate::logging::field("workspace_id", &p.workspace_id),
            crate::logging::field("client_id", &p.client_id),
        ],
    );
    let url = callback_url(&p.redirect_uri, &[("code", &code), ("state", &p.state)]);
    Ok(Json(json!({"data": {"redirect_uri": url}})))
}
