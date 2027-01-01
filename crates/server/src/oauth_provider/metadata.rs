//! RFC 8414 Authorization Server Metadata, OAuth config resolution, and JWKS endpoints.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, EllipticCurve, EllipticCurveKeyParameters,
    EllipticCurveKeyType, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse,
};
use serde_json::json;

use super::helpers::{
    Es256SigningMaterial, is_loopback_origin, load_or_create_signing_material,
    load_or_create_signing_material_for, now_ms, record_oauth_db_error,
};
use crate::http::{AppState, SharedState, resource_base};
use crate::tools::ToolRuntime;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::secrets::SecretOwnerType;

fn jwks_from_material(mat: Es256SigningMaterial) -> JwkSet {
    let jwk = Jwk {
        common: CommonParameters {
            public_key_use: Some(PublicKeyUse::Signature),
            key_operations: None,
            key_algorithm: Some(KeyAlgorithm::ES256),
            key_id: Some(mat.kid),
            x509_url: None,
            x509_chain: None,
            x509_sha1_fingerprint: None,
            x509_sha256_fingerprint: None,
        },
        algorithm: AlgorithmParameters::EllipticCurve(EllipticCurveKeyParameters {
            key_type: EllipticCurveKeyType::EC,
            curve: EllipticCurve::P256,
            x: mat.x_b64,
            y: mat.y_b64,
        }),
    };
    JwkSet { keys: vec![jwk] }
}

/// Public JWKS for the built-in Authorization Server of a workspace.
pub fn workspace_jwks(rt: &ToolRuntime, workspace_id: &str, now: i64) -> Result<JwkSet, String> {
    let mat = load_or_create_signing_material(rt, workspace_id, now)?;
    Ok(jwks_from_material(mat))
}

/// Public JWKS for the built-in Authorization Server of a standalone proxy.
pub fn proxy_jwks(rt: &ToolRuntime, proxy_id: &str, now: i64) -> Result<JwkSet, String> {
    let mat =
        load_or_create_signing_material_for(rt, SecretOwnerType::ProxyInstance, proxy_id, now)?;
    Ok(jwks_from_material(mat))
}

/// Existing installations may have saved the MCP endpoint as their built-in
/// issuer. Discovery, token minting, and verification must agree on the origin.
pub fn resolved_config(
    rt: &ToolRuntime,
    workspace_id: &str,
    base: &str,
) -> Result<(repo::OAuthConfig, bool), repo::AuthError> {
    let conn = mcp_studio_core::lock(&rt.db);
    let saved = repo::get_oauth_config(conn.conn(), workspace_id)?;
    let resource = format!("{base}/mcp");
    let mut cfg = saved.unwrap_or_else(|| repo::OAuthConfig {
        workspace_id: workspace_id.to_owned(),
        issuer: String::new(),
        client_id: None,
        scopes: vec![],
        audience: None,
        resource: None,
        pkce_required: true,
        jwks_cache_ttl_ms: 0,
        introspection: false,
        access_token_ttl_secs: None,
        updated_at: 0,
    });
    let issuer = cfg.issuer.trim_end_matches('/');
    let builtin = issuer.is_empty() || issuer == base || issuer == resource;
    if builtin {
        cfg.issuer = base.to_owned();
        cfg.resource = Some(resource);
        if cfg.scopes.is_empty() {
            cfg.scopes = default_scopes();
        }
    }
    Ok((cfg, builtin))
}

pub(super) fn supported_scopes(
    state: &AppState,
    workspace_id: &str,
) -> Result<Vec<String>, String> {
    let cfg = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        repo::get_oauth_config(conn.conn(), workspace_id).map_err(|e| {
            record_oauth_db_error(
                state,
                "failed to load workspace oauth config for scopes",
                "workspace_id",
                workspace_id,
                e,
            )
        })?
    };
    if let Some(c) = cfg
        && !c.scopes.is_empty()
    {
        return Ok(c.scopes);
    }
    Ok(default_scopes())
}

pub(super) fn default_scopes() -> Vec<String> {
    vec![
        "tools:read".to_string(),
        "virtual:write".to_string(),
        "tickets:read".to_string(),
        "tickets:write".to_string(),
    ]
}

pub(super) fn workspace_oauth_enabled(
    state: &AppState,
    workspace_id: &str,
) -> Result<bool, String> {
    let methods = state
        .runtime
        .cached_auth_methods(workspace_id)
        .map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to load workspace oauth methods",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            format!("failed to load workspace oauth methods: {e}")
        })?;
    let enabled = crate::auth::workspace_oauth_active(&methods, None);
    if !enabled {
        return Ok(false);
    }
    let base = resource_base(state, workspace_id)?;
    match resolved_config(&state.runtime, workspace_id, &base) {
        Ok((_, active)) => Ok(active),
        Err(e) => {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to resolve workspace oauth config",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            Err(format!("failed to resolve workspace oauth config: {e}"))
        }
    }
}

// ---------------------------------------------------------------- Metadata endpoints

/// RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`
/// and `/.well-known/oauth-authorization-server/mcp`).
pub async fn authorization_server_metadata(
    State(state): State<SharedState>,
    workspace_id: String,
) -> Response {
    match workspace_oauth_enabled(&state, &workspace_id) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": { "code": "not_found", "message": "workspace OAuth is not active" } })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
            )
                .into_response();
        }
    }
    let issuer = match resource_base(&state, &workspace_id) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
            )
                .into_response();
        }
    };
    if is_loopback_origin(&issuer) {
        state.control.logger.warn(
            "OAuth metadata advertised with loopback issuer; external clients require an active tunnel",
            &[
                crate::logging::field("workspace_id", &workspace_id),
                crate::logging::field("issuer", &issuer),
            ],
        );
    }
    let scopes = match supported_scopes(&state, &workspace_id) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
            )
                .into_response();
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "registration_endpoint": format!("{issuer}/oauth/register"),
            "revocation_endpoint": format!("{issuer}/oauth/revoke"),
            "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
            "scopes_supported": scopes,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "service_documentation": "https://modelcontextprotocol.io/specification/draft/basic/authorization",
        })),
    )
        .into_response()
}

/// `GET /.well-known/jwks.json`
pub async fn jwks_endpoint(State(state): State<SharedState>, workspace_id: String) -> Response {
    match workspace_oauth_enabled(&state, &workspace_id) {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "server_error", "error_description": "database error" })),
            )
                .into_response();
        }
    }
    let now = now_ms();
    match workspace_jwks(&state.runtime, &workspace_id, now) {
        Ok(jwks) => (StatusCode::OK, Json(jwks)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "error_description": e })),
        )
            .into_response(),
    }
}
