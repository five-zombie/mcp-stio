//! Control Plane API handlers for Agent Support GitHub App configuration (`AS-A.3`).
//!
//! Endpoints:
//! - `GET  /api/control/agent-support`      — returns masked config (never plaintext/ciphertext PEM)
//! - `PUT  /api/control/agent-support`      — validates, encrypts private key with master key, saves, invalidates token cache
//! - `POST /api/control/agent-support/test` — verifies `app_id`, `installation_id`, and RSA private key against GitHub API

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use super::client::{GitHubAppError, validate_rsa_private_key_pem, verify_github_app_connection};
use super::resolve_github_endpoint;
use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::agent_support::{
    self, AgentSupportConfigInput, AgentSupportError, PROVIDER_GITHUB_APP, validate_app_id,
    validate_installation_id,
};

#[derive(Debug, Deserialize)]
pub struct AgentSupportPutBody {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub installation_id: String,
    /// Write-only RSA PEM private key (never returned in GET).
    #[serde(default, alias = "private_key_pem")]
    pub private_key: Option<String>,
    #[serde(default)]
    pub clear_private_key: bool,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    #[serde(default)]
    pub default_labels: Vec<String>,
}

fn default_provider() -> String {
    PROVIDER_GITHUB_APP.to_string()
}

#[derive(Debug, Default, Deserialize)]
pub struct AgentSupportTestBody {
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub installation_id: Option<String>,
    #[serde(default, alias = "private_key_pem")]
    pub private_key: Option<String>,
}

fn map_storage_err(e: AgentSupportError) -> ApiError {
    match e {
        AgentSupportError::Invalid(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        AgentSupportError::Crypto => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret_crypto_error",
            "failed to encrypt or decrypt agent support private key",
        ),
        AgentSupportError::Db(msg) => {
            ApiError::owned(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", msg)
        }
    }
}

/// `GET /api/control/agent-support`
pub async fn agent_support_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let view = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        agent_support::get_config_view(db.conn()).map_err(map_storage_err)?
    };
    Ok(Json(json!({ "data": view })).into_response())
}

/// `PUT /api/control/agent-support`
pub async fn agent_support_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AgentSupportPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    // Validate RSA PEM parsability before encrypting and saving.
    if !body.clear_private_key
        && let Some(ref raw_pem) = body.private_key
        && !raw_pem.trim().is_empty()
    {
        validate_rsa_private_key_pem(raw_pem).map_err(GitHubAppError::into_api_error)?;
    }

    let input = AgentSupportConfigInput {
        enabled: body.enabled,
        provider: body.provider,
        app_id: body.app_id,
        installation_id: body.installation_id,
        private_key_pem: body.private_key,
        clear_private_key: body.clear_private_key,
        allowed_repos: body.allowed_repos,
        default_labels: body.default_labels,
    };

    let view = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let saved =
            agent_support::save_config(db.conn(), &state.runtime.master_key.key, &input, now)
                .map_err(map_storage_err)?;
        let uid_str = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(uid_str.as_str()),
            "agent_support.config.updated",
            Some("agent_support"),
            Some("global"),
            now,
        );
        saved
    };

    // Invalidate any cached installation token so updated credentials take effect immediately.
    mcp_studio_core::lock(&state.runtime.agent_support_cache).invalidate();

    Ok(Json(json!({ "data": view })).into_response())
}

/// `POST /api/control/agent-support/test`
pub async fn agent_support_test(
    State(state): State<SharedState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let body: AgentSupportTestBody = if raw_body.iter().all(u8::is_ascii_whitespace) {
        AgentSupportTestBody::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "request body must be valid JSON",
            )
        })?
    };

    let (saved_view, saved_key) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let view = agent_support::get_config_view(db.conn()).map_err(map_storage_err)?;
        let key =
            agent_support::load_decrypted_private_key(db.conn(), &state.runtime.master_key.key)
                .map_err(map_storage_err)?;
        (view, key)
    };

    let app_id_raw = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(saved_view.app_id.as_str());
    let app_id = validate_app_id(app_id_raw).map_err(map_storage_err)?;
    if app_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "app_id is required to test GitHub App connection",
        ));
    }

    let inst_raw = body
        .installation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(saved_view.installation_id.as_str());
    let installation_id = validate_installation_id(inst_raw).map_err(map_storage_err)?;
    if installation_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "installation_id is required to test GitHub App connection",
        ));
    }

    let private_key_pem: Zeroizing<String> = match body
        .private_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Zeroizing::new(raw.to_string()),
        None => saved_key.ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "secret_missing",
                "private_key is required (save a GitHub App private key or supply one in the test request)",
            )
        })?,
    };
    validate_rsa_private_key_pem(&private_key_pem).map_err(GitHubAppError::into_api_error)?;

    let (api_base, policy) = resolve_github_endpoint(&state.runtime);
    let app_id_bg = app_id.clone();
    let inst_id_bg = installation_id.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        verify_github_app_connection(&api_base, &app_id_bg, &inst_id_bg, &private_key_pem, policy)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "GitHub App connection test worker failed",
        )
    })?
    .map_err(GitHubAppError::into_api_error)?;

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let uid_str = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(uid_str.as_str()),
            "agent_support.connection.tested",
            Some("agent_support"),
            Some(&outcome.app_id),
            now_ms(),
        );
    }

    Ok(Json(json!({
        "data": {
            "ok": true,
            "app_id": outcome.app_id,
            "app_slug": outcome.app_slug,
            "app_name": outcome.app_name,
            "bot_login": outcome.bot_login,
            "installation_id": outcome.installation_id,
            "installation_account": outcome.installation_account,
            "repository_selection": outcome.repository_selection,
            "permissions": outcome.permissions,
            "token_expires_at": outcome.token_expires_at,
        }
    }))
    .into_response())
}
