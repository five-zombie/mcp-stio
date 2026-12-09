//! Built-in OAuth 2.1 Authorization Server + RFC 7591 Dynamic Client Registration (DCR)
//! for per-workspace MCP listeners.
//!
//! Enables cloud 3rd-party MCP clients (Gemini, Claude, ChatGPT, MCP Inspector) to connect
//! to a tunneled workspace listener (`https://<hostname>/mcp`) via:
//! - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` & `/mcp`)
//! - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server` & `/mcp`)
//! - RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
//! - Authorization Code + PKCE S256 (`GET /oauth/authorize`, approval in the dashboard)
//! - Token Exchange + Refresh Rotation (`POST /oauth/token`)
//! - Token Revocation (`POST /oauth/revoke`)
//! - JWKS Public Key Endpoint (`GET /.well-known/jwks.json`)

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, EllipticCurve, EllipticCurveKeyParameters,
    EllipticCurveKeyType, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::control::{ApiError, ApiJson, require_csrf, session_from};
use crate::http::{AppState, SharedState, resource_base};
use crate::tools::ToolRuntime;
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::proxy_hub as proxy_repo;
use mcp_studio_storage::secrets::{self, SecretOwnerType};

const SIGNING_KEY_SECRET_NAME: &str = "oauth_es256_pkcs8_v1";
/// Default 1-year (365-day) lifetime for built-in OAuth tokens so cloud MCP clients
/// without automatic background refresh (e.g. Gemini Web) stay connected without
/// hitting 32-bit JS `setTimeout` overflow or premature client-side expiry caps (AUD-20).
const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = repo::DEFAULT_OAUTH_ACCESS_TTL_SECS;
const DEFAULT_REFRESH_TOKEN_TTL_MS: i64 = repo::DEFAULT_OAUTH_REFRESH_TTL_MS;
const AUTH_CODE_TTL_MS: i64 = 10 * 60 * 1000;
const MAX_DCR_PER_WORKSPACE: usize = 64;
const DCR_IDLE_PRUNE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const DCR_PRUNE_BATCH: usize = 16;

struct Es256SigningMaterial {
    kid: String,
    pkcs8_der: Vec<u8>,
    x_b64: String,
    y_b64: String,
}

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

fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_nopad(&digest)
}

fn valid_pkce_param(raw: &str) -> bool {
    (43..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn is_loopback_origin(url: &str) -> bool {
    let Some(orig) = origin_of(url) else {
        return false;
    };
    let Some((_, authority)) = orig.split_once("://") else {
        return false;
    };
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn resolve_dashboard_origin(state: &AppState) -> Option<String> {
    mcp_studio_core::lock(&state.control.dashboard_origin)
        .clone()
        .or_else(|| state.control.instance.control_plane_public_origin.clone())
        .or_else(|| {
            let inst = &state.control.instance;
            let host = inst.control_plane_host.as_str();
            (matches!(host, "localhost" | "::1" | "127.0.0.1") && inst.control_plane_port != 0)
                .then(|| {
                    format!(
                        "http://{}:{}",
                        crate::control::host_bracket(host),
                        inst.control_plane_port
                    )
                })
        })
}

fn consent_redirect_response(origin: &str, id: &str) -> Response {
    let url = format!("{origin}/?consent={id}");
    (
        StatusCode::SEE_OTHER,
        [("location", url.as_str()), ("cache-control", "no-store")],
    )
        .into_response()
}

fn missing_dashboard_origin_response() -> Response {
    html_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Dashboard Origin Unavailable",
        "Configure control_plane.public_origin or sign into the MCP Studio dashboard before authorizing this client.",
    )
}

fn validate_auth_code_redirect_and_pkce(
    record: &repo::AuthCodeRecord,
    form: &TokenRequestForm,
    verifier: &str,
) -> Result<(), Response> {
    if let Some(ru) = form
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && ru != record.redirect_uri
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        ));
    }

    if record.code_challenge_method != "S256"
        || !constant_eq_str(&pkce_s256(verifier), &record.code_challenge)
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE code_verifier verification failed",
        ));
    }

    Ok(())
}

fn constant_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn signing_material_from_pkcs8(pkcs8_der: Vec<u8>) -> Result<Es256SigningMaterial, String> {
    let rng = SystemRandom::new();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der, &rng)
        .map_err(|_| "invalid ES256 PKCS#8 key".to_string())?;
    let pub_bytes = pair.public_key().as_ref();
    // Uncompressed P-256 point: 0x04 || X(32) || Y(32)
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected P-256 public key encoding".to_string());
    }
    let x_b64 = base64url_nopad(&pub_bytes[1..33]);
    let y_b64 = base64url_nopad(&pub_bytes[33..65]);
    let kid_digest = Sha256::digest(pub_bytes);
    let kid = format!("es256-{}", hex::encode(&kid_digest[..8]));
    Ok(Es256SigningMaterial {
        kid,
        pkcs8_der,
        x_b64,
        y_b64,
    })
}

fn load_or_create_signing_material_for(
    rt: &ToolRuntime,
    owner_type: SecretOwnerType,
    owner_id: &str,
    now: i64,
) -> Result<Es256SigningMaterial, String> {
    let conn = mcp_studio_core::lock(&rt.db);
    if let Some(existing) = secrets::get_secret(
        conn.conn(),
        &rt.master_key.key,
        owner_type,
        owner_id,
        SIGNING_KEY_SECRET_NAME,
    )
    .map_err(|e| e.to_string())?
    {
        return signing_material_from_pkcs8(existing.to_vec());
    }

    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "failed to generate ES256 keypair".to_string())?;
    let pkcs8_der = doc.as_ref().to_vec();
    let kv = secrets::current_key_version(conn.conn()).unwrap_or(1);
    secrets::put_secret(
        conn.conn(),
        &rt.master_key.key,
        kv,
        owner_type,
        owner_id,
        SIGNING_KEY_SECRET_NAME,
        &pkcs8_der,
        now,
    )
    .map_err(|e| format!("failed to persist ES256 signing key: {e}"))?;

    signing_material_from_pkcs8(pkcs8_der)
}

fn load_or_create_signing_material(
    rt: &ToolRuntime,
    workspace_id: &str,
    now: i64,
) -> Result<Es256SigningMaterial, String> {
    load_or_create_signing_material_for(rt, SecretOwnerType::WorkspaceOauth, workspace_id, now)
}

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

fn supported_scopes(state: &AppState, workspace_id: &str) -> Vec<String> {
    let cfg = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        repo::get_oauth_config(conn.conn(), workspace_id)
            .ok()
            .flatten()
    };
    if let Some(c) = cfg
        && !c.scopes.is_empty()
    {
        return c.scopes;
    }
    default_scopes()
}

fn default_scopes() -> Vec<String> {
    vec![
        "tools:read".to_string(),
        "virtual:write".to_string(),
        "tickets:read".to_string(),
        "tickets:write".to_string(),
    ]
}

fn workspace_oauth_enabled(state: &AppState, workspace_id: &str) -> bool {
    let enabled = repo::workspace_has_oauth_enabled(
        mcp_studio_core::lock(&state.runtime.db).conn(),
        workspace_id,
        None,
    )
    .unwrap_or(false);
    enabled
        && matches!(
            resolved_config(
                &state.runtime,
                workspace_id,
                &resource_base(state, workspace_id)
            ),
            Ok((_, true))
        )
}

// ---------------------------------------------------------------- Metadata endpoints

/// RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`
/// and `/.well-known/oauth-authorization-server/mcp`).
pub async fn authorization_server_metadata(
    State(state): State<SharedState>,
    workspace_id: String,
) -> Response {
    if !workspace_oauth_enabled(&state, &workspace_id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "not_found", "message": "workspace OAuth is not active" } })),
        )
            .into_response();
    }
    let issuer = resource_base(&state, &workspace_id);
    if is_loopback_origin(&issuer) {
        state.control.logger.warn(
            "OAuth metadata advertised with loopback issuer; external clients require an active tunnel",
            &[
                crate::logging::field("workspace_id", &workspace_id),
                crate::logging::field("issuer", &issuer),
            ],
        );
    }
    let scopes = supported_scopes(&state, &workspace_id);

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
    if !workspace_oauth_enabled(&state, &workspace_id) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response();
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

// ---------------------------------------------------------------- RFC 7591 Dynamic Client Registration

#[derive(Deserialize)]
pub struct DcrRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

fn valid_redirect_uri(u: &str) -> bool {
    let trimmed = u.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if trimmed.contains('#') {
        return false;
    }
    // OAuth 2.1 allows https:// redirect URIs and http:// loopback URIs (localhost / 127.0.0.1 / [::1]).
    if trimmed.starts_with("https://") {
        return trimmed.len() > "https://".len();
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or("");
        let host = if let Some(inner) = host_port.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        return matches!(host, "localhost" | "127.0.0.1" | "::1");
    }
    false
}

/// `POST /oauth/register` — RFC 7591 Dynamic Client Registration for 3rd-party MCP clients.
pub async fn register_client(
    State(state): State<SharedState>,
    workspace_id: String,
    body: Bytes,
) -> Response {
    if !workspace_oauth_enabled(&state, &workspace_id) {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "OAuth is not enabled on this workspace",
        );
    }

    let req: DcrRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "invalid JSON registration payload",
            );
        }
    };

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1..=16 valid URIs",
        );
    }
    let mut clean_redirects = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        let trimmed = uri.trim();
        if !valid_redirect_uri(trimmed) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uri must use https:// or http:// loopback without fragment",
            );
        }
        clean_redirects.push(trimmed.to_string());
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    if !matches!(
        auth_method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "unsupported token_endpoint_auth_method",
        );
    }

    let grant_types = req.grant_types.unwrap_or_else(|| {
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ]
    });
    for gt in &grant_types {
        if !matches!(gt.as_str(), "authorization_code" | "refresh_token") {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported grant_type",
            );
        }
    }

    let response_types = req
        .response_types
        .unwrap_or_else(|| vec!["code".to_string()]);
    if response_types.iter().any(|rt| rt != "code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only response_type 'code' is supported",
        );
    }

    let allowed = supported_scopes(&state, &workspace_id);
    let requested_scopes: Vec<String> = match req.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw
            .split_whitespace()
            .filter(|s| allowed.iter().any(|a| a == s))
            .map(str::to_string)
            .collect(),
        _ => allowed.clone(),
    };
    let final_scopes = if requested_scopes.is_empty() {
        allowed
    } else {
        requested_scopes
    };

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("MCP Client")
        .chars()
        .take(120)
        .collect::<String>();

    let plaintext_secret = if auth_method == "none" {
        None
    } else {
        Some(accounts::new_token())
    };
    let secret_hash = plaintext_secret
        .as_deref()
        .map(|s| repo::hash_token(s, &state.runtime.token_pepper));

    let now = now_ms();
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let existing = repo::list_dynamic_clients(conn.conn(), &workspace_id).unwrap_or_default();
        if existing.len() >= MAX_DCR_PER_WORKSPACE {
            let pruned = repo::prune_dynamic_clients(
                conn.conn(),
                &workspace_id,
                now,
                DCR_IDLE_PRUNE_MS,
                DCR_PRUNE_BATCH,
            )
            .unwrap_or(0);
            if pruned == 0 || existing.len().saturating_sub(pruned) >= MAX_DCR_PER_WORKSPACE {
                return oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invalid_client_metadata",
                    "maximum dynamic OAuth clients reached for this workspace",
                );
            }
        }
        match repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: &workspace_id,
                client_name: &client_name,
                redirect_uris: &clean_redirects,
                grant_types: &grant_types,
                response_types: &response_types,
                token_endpoint_auth_method: auth_method,
                client_secret_hash: secret_hash.as_deref(),
                scopes: &final_scopes,
                now,
            },
        ) {
            Ok(c) => {
                if let Err(err) = accounts::insert_audit(
                    conn.conn(),
                    "oauth",
                    Some(&c.client_id),
                    "oauth.dcr_registered",
                    Some("workspace"),
                    Some(&workspace_id),
                    None,
                    &json!({ "client_name": client_name }).to_string(),
                    now,
                ) {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &format!("failed to record OAuth DCR audit log: {err}"),
                    );
                }
                c
            }
            Err(e) => {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e.to_string(),
                );
            }
        }
    };

    let mut resp = json!({
        "client_id": created.client_id,
        "client_id_issued_at": now / 1000,
        "client_name": created.client_name,
        "redirect_uris": created.redirect_uris,
        "grant_types": created.grant_types,
        "response_types": created.response_types,
        "token_endpoint_auth_method": created.token_endpoint_auth_method,
        "scope": created.scopes.join(" "),
    });
    if let (Some(sec), Some(obj)) = (plaintext_secret, resp.as_object_mut()) {
        obj.insert("client_secret".to_string(), Value::String(sec));
        obj.insert("client_secret_expires_at".to_string(), json!(0));
    }

    (StatusCode::CREATED, Json(resp)).into_response()
}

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
) -> Result<(String, Vec<String>), &'static str> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Ok(Some(dcr)) = repo::get_dynamic_client(conn.conn(), workspace_id, client_id) {
        if !dcr.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err("redirect_uri is not registered for this client_id");
        }
        let label = if dcr.client_name.trim().is_empty() {
            dcr.client_id
        } else {
            dcr.client_name
        };
        return Ok((label, dcr.scopes));
    }

    if let Ok(Some(cfg)) = repo::get_oauth_config(conn.conn(), workspace_id)
        && cfg.client_id.as_deref() == Some(client_id)
    {
        if !valid_redirect_uri(redirect_uri) {
            return Err("redirect_uri must use https:// or http:// loopback");
        }
        return Ok((client_id.to_string(), cfg.scopes));
    }

    Err("unknown client_id for this workspace")
}

pub struct PendingConsent {
    is_proxy: bool,
    workspace_id: String,
    workspace_title: String,
    client_label: String,
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    state: String,
    challenge: String,
    resource: String,
    expires_at: i64,
}

/// Only the browser visits the dashboard. The connector continues to use
/// the public workspace origin for discovery, registration and token exchange.
pub async fn authorize_get(
    State(state): State<SharedState>,
    workspace_id: String,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if !workspace_oauth_enabled(&state, &workspace_id) {
        return html_error(
            StatusCode::FORBIDDEN,
            "OAuth Disabled",
            "OAuth authentication is not enabled on this workspace.",
        );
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
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Unauthorized Client", msg),
        };

    let ws_title = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::get(conn.conn(), &workspace_id)
            .ok()
            .flatten()
            .map(|w| w.title)
            .unwrap_or_else(|| workspace_id.clone())
    };

    let allowed = if client_scopes.is_empty() {
        supported_scopes(&state, &workspace_id)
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
    let expected_resource = format!("{}/mcp", resource_base(&state, &workspace_id));
    let resource = match q.resource.as_deref() {
        Some(raw) => match validate_target_resource(raw, &expected_resource) {
            Ok(canon) => canon,
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Invalid Resource", msg),
        },
        None => expected_resource,
    };
    let Some(origin) = resolve_dashboard_origin(&state) else {
        return missing_dashboard_origin_response();
    };
    let now = now_ms();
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
    action: ConsentAction,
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
            .map_err(|_| expired_consent())?;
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
        accounts::insert_audit(
            conn.conn(),
            "user",
            Some(&session.user_id.to_string()),
            "proxy.oauth.authorized",
            Some("proxy_instance"),
            Some(&p.workspace_id),
            None,
            &json!({"client_id": p.client_id}).to_string(),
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

    if !workspace_oauth_enabled(&state, &p.workspace_id) {
        return Err(expired_consent());
    }
    let (_, client_scopes) =
        validate_authorize_client(&state, &p.workspace_id, &p.client_id, &p.redirect_uri)
            .map_err(|_| expired_consent())?;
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
    let current_scopes = supported_scopes(&state, &p.workspace_id);
    let expected_resource = format!("{}/mcp", resource_base(&state, &p.workspace_id));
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
    if let Err(e) = accounts::insert_audit(
        conn.conn(),
        "user",
        Some(&session.user_id.to_string()),
        "oauth.authorized",
        Some("workspace"),
        Some(&p.workspace_id),
        None,
        &json!({"client_id": p.client_id, "scopes": p.scopes}).to_string(),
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

// ---------------------------------------------------------------- Token & Revoke Endpoints

#[derive(Deserialize, Default)]
pub struct TokenRequestForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub resource: Option<String>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientAuthUsed {
    Basic,
    Post,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientCredentials {
    client_id: Option<String>,
    client_secret: Option<String>,
    method: ClientAuthUsed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientCredsError {
    InvalidRequest(&'static str),
    InvalidBasicHeader(&'static str),
}

fn canonicalize_http_uri(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("resource parameter must not be empty");
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return Err("resource URI must not contain whitespace");
    }
    if trimmed.contains('#') {
        return Err("resource URI must not contain a fragment");
    }
    if trimmed.contains('?') {
        return Err("resource URI must not contain a query");
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("resource URI must include an http or https scheme");
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("resource URI must use http or https");
    }
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("resource URI must include a valid host");
    }
    let (host, port_opt) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("resource URI has malformed IPv6 host");
        };
        let host = authority[..=end].to_ascii_lowercase();
        let after = &authority[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err("resource URI has invalid port");
        };
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    if host.is_empty() || host == "[]" {
        return Err("resource URI must include a host");
    }
    let norm_authority = match port_opt {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
                return Err("resource URI has invalid port");
            }
            if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
                host
            } else {
                format!("{host}:{p}")
            }
        }
        None => host,
    };
    let norm_path = match path_rest {
        Some(p) => {
            let trimmed_path = p.trim_end_matches('/');
            if trimmed_path.is_empty() {
                String::new()
            } else {
                format!("/{trimmed_path}")
            }
        }
        None => String::new(),
    };
    Ok(format!("{scheme}://{norm_authority}{norm_path}"))
}

fn validate_target_resource(raw: &str, expected: &str) -> Result<String, &'static str> {
    let canon = canonicalize_http_uri(raw)?;
    let expected_canon = canonicalize_http_uri(expected)?;
    if canon != expected_canon {
        return Err("resource must identify this MCP endpoint");
    }
    Ok(canon)
}

fn parse_client_credentials(
    headers: &HeaderMap,
    form: &TokenRequestForm,
) -> Result<ClientCredentials, ClientCredsError> {
    let body_cid = form
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let body_csec = form
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(auth_hdr) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && auth_hdr.len() >= 6
        && auth_hdr[..6].eq_ignore_ascii_case("basic ")
    {
        if body_csec.is_some() {
            return Err(ClientCredsError::InvalidRequest(
                "client must not use both HTTP Basic and form body client_secret",
            ));
        }
        let b64 = auth_hdr[6..].trim();
        let decoded = base64url_or_std_decode(b64).map_err(|_| {
            ClientCredsError::InvalidBasicHeader("malformed Basic authorization header")
        })?;
        let pair = String::from_utf8(decoded).map_err(|_| {
            ClientCredsError::InvalidBasicHeader("malformed Basic authorization header")
        })?;
        let Some((raw_id, raw_sec)) = pair.split_once(':') else {
            return Err(ClientCredsError::InvalidBasicHeader(
                "malformed Basic authorization header",
            ));
        };
        let cid = percent_decode(raw_id);
        let csec = percent_decode(raw_sec);
        if cid.is_empty() {
            return Err(ClientCredsError::InvalidBasicHeader(
                "Basic authorization header missing client_id",
            ));
        }
        if let Some(ref bcid) = body_cid
            && bcid != &cid
        {
            return Err(ClientCredsError::InvalidRequest(
                "client_id mismatch between Authorization header and request body",
            ));
        }
        return Ok(ClientCredentials {
            client_id: Some(cid),
            client_secret: if csec.is_empty() { None } else { Some(csec) },
            method: ClientAuthUsed::Basic,
        });
    }

    let method = if body_csec.is_some() {
        ClientAuthUsed::Post
    } else {
        ClientAuthUsed::None
    };
    Ok(ClientCredentials {
        client_id: body_cid,
        client_secret: body_csec,
        method,
    })
}

fn base64url_or_std_decode(input: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn authenticate_token_client(
    state: &SharedState,
    workspace_id: &str,
    expected_client_id: &str,
    creds: &ClientCredentials,
    now: i64,
) -> Result<(), Response> {
    if let Some(cid) = creds.client_id.as_deref()
        && cid != expected_client_id
    {
        return Err(oauth_invalid_client("client_id does not match grant"));
    }

    let conn = mcp_studio_core::lock(&state.runtime.db);
    let dcr = repo::get_dynamic_client(conn.conn(), workspace_id, expected_client_id)
        .ok()
        .flatten();

    if let Some(client) = dcr {
        match client.token_endpoint_auth_method.as_str() {
            "client_secret_basic" => {
                if creds.method != ClientAuthUsed::Basic {
                    return Err(oauth_invalid_client(
                        "client must authenticate using HTTP Basic (client_secret_basic)",
                    ));
                }
            }
            "client_secret_post" => {
                if creds.method != ClientAuthUsed::Post {
                    return Err(oauth_invalid_client(
                        "client must authenticate using form body client_secret (client_secret_post)",
                    ));
                }
            }
            "none" => {
                if creds.method != ClientAuthUsed::None {
                    return Err(oauth_invalid_client(
                        "public client (token_endpoint_auth_method=none) must not send client_secret",
                    ));
                }
            }
            _ => {
                return Err(oauth_invalid_client("unsupported client auth method"));
            }
        }

        if !repo::verify_dynamic_client_secret(
            conn.conn(),
            workspace_id,
            expected_client_id,
            creds.client_secret.as_deref(),
            &state.runtime.token_pepper,
        )
        .unwrap_or(false)
        {
            return Err(oauth_invalid_client("client authentication failed"));
        }
        repo::touch_dynamic_client(conn.conn(), workspace_id, expected_client_id, now).map_err(
            |err| {
                oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("failed to update OAuth client activity: {err}"),
                )
            },
        )?;
    }

    Ok(())
}

/// `POST /oauth/token` — Authorization Code (+ PKCE S256) & Refresh Token grant handler.
pub async fn token_endpoint(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !workspace_oauth_enabled(&state, &workspace_id) {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "OAuth is not enabled on this workspace",
        );
    }

    let form: TokenRequestForm = if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"))
    {
        match serde_json::from_slice(&body) {
            Ok(f) => f,
            Err(_) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "invalid JSON token request",
                );
            }
        }
    } else {
        match parse_form_urlencoded(&body) {
            Ok(f) => f,
            Err(_) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "invalid form-urlencoded token request",
                );
            }
        }
    };

    let grant_type = form.grant_type.as_deref().unwrap_or("").trim();
    let creds = match parse_client_credentials(&headers, &form) {
        Ok(c) => c,
        Err(ClientCredsError::InvalidRequest(msg)) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg);
        }
        Err(ClientCredsError::InvalidBasicHeader(msg)) => {
            return oauth_invalid_client(msg);
        }
    };
    let now = now_ms();
    let issuer = resource_base(&state, &workspace_id);
    let audience = format!("{issuer}/mcp");
    if let Some(raw_res) = form.resource.as_deref()
        && let Err(msg) = validate_target_resource(raw_res, &audience)
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_target", msg);
    }

    match grant_type {
        "authorization_code" => {
            let Some(code) = form
                .code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code is required",
                );
            };
            let Some(verifier) = form
                .code_verifier
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code_verifier is required",
                );
            };
            if !valid_pkce_param(verifier) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code_verifier must be 43..=128 unreserved characters (RFC 7636)",
                );
            }

            // Peek read-only first so failed resource/client/PKCE checks never burn an active code.
            let record = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match repo::peek_auth_code(
                    conn.conn(),
                    &workspace_id,
                    code,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(repo::AuthCodeLookup::Active(r)) => r,
                    Ok(repo::AuthCodeLookup::GraceConflict) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code was recently used by a concurrent request",
                        );
                    }
                    Ok(repo::AuthCodeLookup::ReplayRevoked) => {
                        if let Err(err) = repo::consume_auth_code(
                            conn.conn(),
                            &workspace_id,
                            code,
                            now,
                            &state.runtime.token_pepper,
                        ) {
                            return oauth_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                &format!("failed to consume replayed authorization code: {err}"),
                            );
                        }
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Ok(repo::AuthCodeLookup::InvalidOrExpired) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };

            if !grant_targets_workspace(record.resource.as_deref(), &issuer, &audience) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "The authorized resource has changed.",
                );
            }
            if let Err(resp) =
                authenticate_token_client(&state, &workspace_id, &record.client_id, &creds, now)
            {
                return resp;
            }
            if let Err(resp) = validate_auth_code_redirect_and_pkce(&record, &form, verifier) {
                return resp;
            }

            let consumed = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match repo::consume_auth_code(
                    conn.conn(),
                    &workspace_id,
                    code,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };

            issue_token_pair(
                &state,
                &workspace_id,
                &issuer,
                &consumed.client_id,
                consumed.user_id,
                &consumed.scopes,
                &audience,
                None,
                now,
            )
        }
        "refresh_token" => {
            let Some(raw_rt) = form
                .refresh_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };

            // AUD-21: peek read-only first so failed resource/client auth never burns an active refresh token.
            let record = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match repo::peek_refresh_token(
                    conn.conn(),
                    &workspace_id,
                    raw_rt,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(repo::RefreshTokenLookup::Active(r)) => r,
                    Ok(repo::RefreshTokenLookup::GraceConflict) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token was recently rotated by a concurrent request",
                        );
                    }
                    Ok(repo::RefreshTokenLookup::ReplayRevoked) => {
                        // Replay outside grace window: revoke remaining active tokens in the client family.
                        if let Err(err) = repo::consume_refresh_token(
                            conn.conn(),
                            &workspace_id,
                            raw_rt,
                            now,
                            &state.runtime.token_pepper,
                        ) {
                            return oauth_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                &format!("failed to consume replayed refresh token: {err}"),
                            );
                        }
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token is invalid, expired, or revoked",
                        );
                    }
                    Ok(repo::RefreshTokenLookup::InvalidOrExpired) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token is invalid, expired, or revoked",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };

            if !grant_targets_workspace(record.resource.as_deref(), &issuer, &audience) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "The authorized resource has changed.",
                );
            }
            if let Err(resp) =
                authenticate_token_client(&state, &workspace_id, &record.client_id, &creds, now)
            {
                return resp;
            }

            let scopes = match form.scope.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    let narrowed: Vec<String> = raw
                        .split_whitespace()
                        .filter(|s| record.scopes.iter().any(|orig| orig == s))
                        .map(str::to_string)
                        .collect();
                    if narrowed.is_empty() {
                        record.scopes
                    } else {
                        narrowed
                    }
                }
                _ => record.scopes,
            };

            issue_token_pair(
                &state,
                &workspace_id,
                &issuer,
                &record.client_id,
                record.user_id,
                &scopes,
                &audience,
                Some(raw_rt),
                now,
            )
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token",
        ),
    }
}

// Older grants used the bare workspace origin or omitted the resource.
fn grant_targets_workspace(saved: Option<&str>, issuer: &str, resource: &str) -> bool {
    saved.is_none_or(|s| {
        s == issuer
            || s == resource
            || canonicalize_http_uri(s)
                .ok()
                .zip(canonicalize_http_uri(resource).ok())
                .is_some_and(|(a, b)| a == b)
    })
}

fn workspace_access_ttl_secs(rt: &ToolRuntime, workspace_id: &str) -> i64 {
    let conn = mcp_studio_core::lock(&rt.db);
    repo::get_oauth_config(conn.conn(), workspace_id)
        .ok()
        .flatten()
        .and_then(|c| c.access_token_ttl_secs)
        .filter(|&s| s >= 60)
        .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS)
}

#[allow(clippy::too_many_arguments)] // maps directly to RFC 6749 token issuance claims & DB columns
fn issue_token_pair(
    state: &Arc<AppState>,
    workspace_id: &str,
    issuer: &str,
    client_id: &str,
    user_id: i64,
    scopes: &[String],
    audience: &str,
    rotate_from: Option<&str>,
    now: i64,
) -> Response {
    let mat = match load_or_create_signing_material(&state.runtime, workspace_id, now) {
        Ok(m) => m,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e),
    };

    let access_ttl_secs = workspace_access_ttl_secs(&state.runtime, workspace_id);
    let refresh_ttl_ms = (access_ttl_secs.saturating_mul(1000)).max(DEFAULT_REFRESH_TOKEN_TTL_MS);
    let now_secs = now / 1000;
    let exp_secs = now_secs.saturating_add(access_ttl_secs);
    let scope_str = scopes.join(" ");
    let jti = accounts::new_id();

    let claims = json!({
        "iss": issuer,
        "sub": format!("user:{user_id}:{client_id}"),
        "aud": audience,
        "client_id": client_id,
        "workspace_id": workspace_id,
        "scope": scope_str,
        "iat": now_secs,
        "exp": exp_secs,
        "jti": jti,
    });

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(mat.kid);
    let enc_key = EncodingKey::from_ec_der(&mat.pkcs8_der);
    let access_token = match encode(&header, &claims, &enc_key) {
        Ok(t) => t,
        Err(e) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("JWT signing failed: {e}"),
            );
        }
    };

    let refresh_token = accounts::new_token();
    let new_rt = repo::NewRefreshToken {
        raw_token: &refresh_token,
        workspace_id,
        client_id,
        user_id,
        scopes,
        resource: Some(audience),
        expires_at: now.saturating_add(refresh_ttl_ms),
        now,
        pepper: &state.runtime.token_pepper,
    };
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Some(old_rt) = rotate_from {
            match repo::rotate_refresh_token_atomic(conn.conn(), workspace_id, old_rt, &new_rt) {
                Ok(repo::RefreshTokenLookup::Active(_)) => {}
                Ok(repo::RefreshTokenLookup::GraceConflict) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token was recently rotated by a concurrent request",
                    );
                }
                Ok(
                    repo::RefreshTokenLookup::ReplayRevoked
                    | repo::RefreshTokenLookup::InvalidOrExpired,
                ) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token is invalid, expired, or revoked",
                    );
                }
                Err(e) => {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &e.to_string(),
                    );
                }
            }
        } else if let Err(e) = repo::store_refresh_token(conn.conn(), &new_rt) {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &e.to_string(),
            );
        }
    }

    (
        StatusCode::OK,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": access_ttl_secs,
            "refresh_token": refresh_token,
            "scope": scope_str,
        })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
pub struct RevokeForm {
    pub token: Option<String>,
}

/// `POST /oauth/revoke` — RFC 7009 token revocation.
pub async fn revoke_endpoint(
    State(state): State<SharedState>,
    workspace_id: String,
    body: Bytes,
) -> Response {
    let form: RevokeForm = parse_form_urlencoded(&body).unwrap_or_default();
    if let Some(tok) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let now = now_ms();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = repo::revoke_refresh_token(
            conn.conn(),
            &workspace_id,
            tok,
            now,
            &state.runtime.token_pepper,
        ) {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &e.to_string(),
            );
        }
    }
    (StatusCode::OK, Json(json!({ "revoked": true }))).into_response()
}

// ---------------------------------------------------------------- Standalone Proxy Built-in OAuth 2.1 (No MCP Scopes)

/// Resolve OAuth configuration for a standalone proxy.
/// Returns `(OAuthConfig, is_builtin)`. Always keeps `scopes = []` because proxy
/// handles edge authentication only (never MCP tool scopes).
pub fn proxy_resolved_config(
    rt: &ToolRuntime,
    proxy_id: &str,
    base: &str,
) -> Result<(repo::OAuthConfig, bool), String> {
    let conn = mcp_studio_core::lock(&rt.db);
    let saved = proxy_repo::get_oauth_config(conn.conn(), proxy_id).map_err(|e| e.to_string())?;
    let base_clean = base.trim_end_matches('/').to_string();
    let mut cfg = match saved {
        Some(p) => repo::OAuthConfig {
            workspace_id: proxy_id.to_string(),
            issuer: p.issuer,
            client_id: p.client_id,
            scopes: Vec::new(),
            audience: p.audience,
            resource: p.resource,
            pkce_required: p.pkce_required,
            jwks_cache_ttl_ms: p.jwks_cache_ttl_ms,
            introspection: false,
            access_token_ttl_secs: p.access_token_ttl_secs,
            updated_at: p.updated_at,
        },
        None => repo::OAuthConfig {
            workspace_id: proxy_id.to_string(),
            issuer: String::new(),
            client_id: None,
            scopes: Vec::new(),
            audience: None,
            resource: None,
            pkce_required: true,
            jwks_cache_ttl_ms: 600_000,
            introspection: false,
            access_token_ttl_secs: None,
            updated_at: 0,
        },
    };
    let issuer = cfg.issuer.trim().trim_end_matches('/');
    let mcp_resource = format!("{base_clean}/mcp");
    let builtin = issuer.is_empty() || issuer == base_clean || issuer == mcp_resource;
    if builtin {
        // AUD-21: always align built-in Proxy OAuth `iss` & `resource` with the active proxy base
        // so `verify_oauth_jwt` accepts tokens whose `aud` includes `issuer`.
        cfg.issuer = base_clean.clone();
        cfg.resource = Some(base_clean);
    }
    Ok((cfg, builtin))
}

pub fn proxy_oauth_enabled(state: &AppState, proxy_id: &str) -> bool {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    proxy_repo::list_auth_methods(conn.conn(), proxy_id)
        .map(|list| list.iter().any(|m| m.enabled && m.method == "oauth"))
        .unwrap_or(false)
}

pub fn proxy_builtin_oauth_enabled(state: &AppState, proxy_id: &str) -> bool {
    if !proxy_oauth_enabled(state, proxy_id) {
        return false;
    }
    let base = crate::proxy_hub::proxy_resource_base(state, proxy_id);
    matches!(
        proxy_resolved_config(&state.runtime, proxy_id, &base),
        Ok((_, true))
    )
}

fn origin_of(uri: &str) -> Option<String> {
    let canon = canonicalize_http_uri(uri).ok()?;
    let (scheme, rest) = canon.split_once("://")?;
    let authority = rest.split('/').next()?;
    Some(format!("{scheme}://{authority}"))
}

fn validate_proxy_resource(raw: &str, base: &str) -> Result<String, &'static str> {
    let canon = canonicalize_http_uri(raw)?;
    let got_origin = origin_of(&canon).ok_or("invalid resource URI")?;
    let exp_origin = origin_of(base).ok_or("invalid proxy origin")?;
    if got_origin != exp_origin {
        return Err("resource must target this proxy origin");
    }
    Ok(canon)
}

fn grant_targets_proxy(saved: Option<&str>, base: &str) -> bool {
    saved.is_none_or(|s| validate_proxy_resource(s, base).is_ok())
}

fn validate_proxy_authorize_client(
    state: &AppState,
    proxy_id: &str,
    client_id: &str,
    redirect_uri: &str,
) -> Result<String, &'static str> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Ok(Some(dcr)) = proxy_repo::get_dynamic_client(conn.conn(), proxy_id, client_id) {
        if !dcr.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err("redirect_uri is not registered for this client_id");
        }
        let label = if dcr.client_name.trim().is_empty() {
            dcr.client_id
        } else {
            dcr.client_name
        };
        return Ok(label);
    }
    if let Ok(Some(cfg)) = proxy_repo::get_oauth_config(conn.conn(), proxy_id)
        && cfg.client_id.as_deref() == Some(client_id)
    {
        if !valid_redirect_uri(redirect_uri) {
            return Err("redirect_uri must use https:// or http:// loopback");
        }
        return Ok(client_id.to_string());
    }
    Err("unknown client_id for this proxy")
}

fn authenticate_proxy_token_client(
    state: &SharedState,
    proxy_id: &str,
    expected_client_id: &str,
    creds: &ClientCredentials,
    now: i64,
) -> Result<(), Response> {
    if let Some(cid) = creds.client_id.as_deref()
        && cid != expected_client_id
    {
        return Err(oauth_invalid_client("client_id does not match grant"));
    }
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let dcr = proxy_repo::get_dynamic_client(conn.conn(), proxy_id, expected_client_id)
        .ok()
        .flatten();
    if let Some(client) = dcr {
        match client.token_endpoint_auth_method.as_str() {
            "client_secret_basic" => {
                if creds.method != ClientAuthUsed::Basic {
                    return Err(oauth_invalid_client(
                        "client must authenticate using HTTP Basic (client_secret_basic)",
                    ));
                }
            }
            "client_secret_post" => {
                if creds.method != ClientAuthUsed::Post {
                    return Err(oauth_invalid_client(
                        "client must authenticate using form body client_secret (client_secret_post)",
                    ));
                }
            }
            "none" => {
                if creds.method != ClientAuthUsed::None {
                    return Err(oauth_invalid_client(
                        "public client (token_endpoint_auth_method=none) must not send client_secret",
                    ));
                }
            }
            _ => return Err(oauth_invalid_client("unsupported client auth method")),
        }
        if !proxy_repo::verify_dynamic_client_secret(
            conn.conn(),
            proxy_id,
            expected_client_id,
            creds.client_secret.as_deref(),
            &state.runtime.token_pepper,
        )
        .unwrap_or(false)
        {
            return Err(oauth_invalid_client("client authentication failed"));
        }
        proxy_repo::touch_dynamic_client(conn.conn(), proxy_id, expected_client_id, now).map_err(
            |err| {
                oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("failed to update proxy OAuth client activity: {err}"),
                )
            },
        )?;
    }
    Ok(())
}

pub async fn proxy_authorization_server_metadata(
    State(state): State<SharedState>,
    proxy_id: String,
) -> Response {
    if !proxy_builtin_oauth_enabled(&state, &proxy_id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "not_found", "message": "proxy built-in OAuth is not active" } })),
        )
            .into_response();
    }
    let issuer = crate::proxy_hub::proxy_resource_base(&state, &proxy_id);
    if is_loopback_origin(&issuer) {
        state.control.logger.warn(
            "Proxy OAuth metadata advertised with loopback issuer; external clients require an active tunnel",
            &[
                crate::logging::field("proxy_id", &proxy_id),
                crate::logging::field("issuer", &issuer),
            ],
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "registration_endpoint": format!("{issuer}/oauth/register"),
            "revocation_endpoint": format!("{issuer}/oauth/revoke"),
            "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
            "scopes_supported": Vec::<String>::new(),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
        })),
    )
        .into_response()
}

pub async fn proxy_jwks_endpoint(State(state): State<SharedState>, proxy_id: String) -> Response {
    if !proxy_builtin_oauth_enabled(&state, &proxy_id) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response();
    }
    let now = now_ms();
    match proxy_jwks(&state.runtime, &proxy_id, now) {
        Ok(jwks) => (StatusCode::OK, Json(jwks)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "error_description": e })),
        )
            .into_response(),
    }
}

pub async fn proxy_register_client(
    State(state): State<SharedState>,
    proxy_id: String,
    body: Bytes,
) -> Response {
    if !proxy_builtin_oauth_enabled(&state, &proxy_id) {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "OAuth is not enabled on this proxy",
        );
    }
    let req: DcrRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "invalid JSON registration payload",
            );
        }
    };
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1..=16 valid URIs",
        );
    }
    let mut clean_redirects = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        let trimmed = uri.trim();
        if !valid_redirect_uri(trimmed) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uri must use https:// or http:// loopback without fragment",
            );
        }
        clean_redirects.push(trimmed.to_string());
    }
    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    if !matches!(
        auth_method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "unsupported token_endpoint_auth_method",
        );
    }
    let grant_types = req.grant_types.unwrap_or_else(|| {
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ]
    });
    for gt in &grant_types {
        if !matches!(gt.as_str(), "authorization_code" | "refresh_token") {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported grant_type",
            );
        }
    }
    let response_types = req
        .response_types
        .unwrap_or_else(|| vec!["code".to_string()]);
    if response_types.iter().any(|rt| rt != "code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only response_type 'code' is supported",
        );
    }
    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("MCP Client")
        .chars()
        .take(120)
        .collect::<String>();
    let plaintext_secret = if auth_method == "none" {
        None
    } else {
        Some(accounts::new_token())
    };
    let secret_hash = plaintext_secret
        .as_deref()
        .map(|s| repo::hash_token(s, &state.runtime.token_pepper));

    let now = now_ms();
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let existing = proxy_repo::list_dynamic_clients(conn.conn(), &proxy_id).unwrap_or_default();
        if existing.len() >= MAX_DCR_PER_WORKSPACE {
            let pruned = proxy_repo::prune_dynamic_clients(
                conn.conn(),
                &proxy_id,
                now,
                DCR_IDLE_PRUNE_MS,
                DCR_PRUNE_BATCH,
            )
            .unwrap_or(0);
            if pruned == 0 || existing.len().saturating_sub(pruned) >= MAX_DCR_PER_WORKSPACE {
                return oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invalid_client_metadata",
                    "maximum dynamic OAuth clients reached for this proxy",
                );
            }
        }
        match proxy_repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: &proxy_id,
                client_name: &client_name,
                redirect_uris: &clean_redirects,
                grant_types: &grant_types,
                response_types: &response_types,
                token_endpoint_auth_method: auth_method,
                client_secret_hash: secret_hash.as_deref(),
                scopes: &[],
                now,
            },
        ) {
            Ok(c) => {
                if let Err(err) = accounts::insert_audit(
                    conn.conn(),
                    "oauth",
                    Some(&c.client_id),
                    "proxy.oauth.dcr_registered",
                    Some("proxy_instance"),
                    Some(&proxy_id),
                    None,
                    &json!({ "client_name": client_name }).to_string(),
                    now,
                ) {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &format!("failed to record OAuth DCR audit log: {err}"),
                    );
                }
                c
            }
            Err(e) => {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e.to_string(),
                );
            }
        }
    };

    let mut resp = json!({
        "client_id": created.client_id,
        "client_id_issued_at": now / 1000,
        "client_name": created.client_name,
        "redirect_uris": created.redirect_uris,
        "grant_types": created.grant_types,
        "response_types": created.response_types,
        "token_endpoint_auth_method": created.token_endpoint_auth_method,
    });
    if let (Some(sec), Some(obj)) = (plaintext_secret, resp.as_object_mut()) {
        obj.insert("client_secret".to_string(), Value::String(sec));
        obj.insert("client_secret_expires_at".to_string(), json!(0));
    }
    (StatusCode::CREATED, Json(resp)).into_response()
}

pub async fn proxy_authorize_get(
    State(state): State<SharedState>,
    proxy_id: String,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if !proxy_builtin_oauth_enabled(&state, &proxy_id) {
        return html_error(
            StatusCode::FORBIDDEN,
            "OAuth Disabled",
            "OAuth authentication is not enabled on this proxy.",
        );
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
    let client_label =
        match validate_proxy_authorize_client(&state, &proxy_id, client_id, redirect_uri) {
            Ok(v) => v,
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Unauthorized Client", msg),
        };
    let proxy_title = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        proxy_repo::get_proxy(conn.conn(), &proxy_id)
            .ok()
            .flatten()
            .map(|p| format!("Proxy: {}", p.title))
            .unwrap_or_else(|| proxy_id.clone())
    };
    let base = crate::proxy_hub::proxy_resource_base(&state, &proxy_id);
    let resource = match q.resource.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match validate_proxy_resource(raw, &base) {
            Ok(canon) => canon,
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Invalid Resource", msg),
        },
        _ => base,
    };

    let Some(origin) = resolve_dashboard_origin(&state) else {
        return missing_dashboard_origin_response();
    };
    let now = now_ms();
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
                is_proxy: true,
                workspace_id: proxy_id,
                workspace_title: proxy_title,
                client_label,
                client_id: client_id.to_owned(),
                redirect_uri: redirect_uri.to_owned(),
                scopes: Vec::new(),
                state: oauth_state.to_owned(),
                challenge: code_challenge.to_owned(),
                resource,
                expires_at: now + AUTH_CODE_TTL_MS,
            },
        );
    }
    consent_redirect_response(&origin, &id)
}

pub async fn proxy_token_endpoint(
    State(state): State<SharedState>,
    proxy_id: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !proxy_builtin_oauth_enabled(&state, &proxy_id) {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "OAuth is not enabled on this proxy",
        );
    }
    let form: TokenRequestForm = if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"))
    {
        match serde_json::from_slice(&body) {
            Ok(f) => f,
            Err(_) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "invalid JSON token request",
                );
            }
        }
    } else {
        match parse_form_urlencoded(&body) {
            Ok(f) => f,
            Err(_) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "invalid form-urlencoded token request",
                );
            }
        }
    };

    let grant_type = form.grant_type.as_deref().unwrap_or("").trim();
    let creds = match parse_client_credentials(&headers, &form) {
        Ok(c) => c,
        Err(ClientCredsError::InvalidRequest(msg)) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg);
        }
        Err(ClientCredsError::InvalidBasicHeader(msg)) => {
            return oauth_invalid_client(msg);
        }
    };
    let now = now_ms();
    let issuer = crate::proxy_hub::proxy_resource_base(&state, &proxy_id);
    if is_loopback_origin(&issuer) {
        state.control.logger.warn(
            "Proxy OAuth metadata advertised with loopback issuer; external clients require an active tunnel",
            &[
                crate::logging::field("proxy_id", &proxy_id),
                crate::logging::field("issuer", &issuer),
            ],
        );
    }
    let requested_resource = match form.resource.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw_res) => match validate_proxy_resource(raw_res, &issuer) {
            Ok(c) => Some(c),
            Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_target", msg),
        },
        None => None,
    };

    match grant_type {
        "authorization_code" => {
            let Some(code) = form
                .code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code is required",
                );
            };
            let Some(verifier) = form
                .code_verifier
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code_verifier is required",
                );
            };
            if !valid_pkce_param(verifier) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code_verifier must be 43..=128 unreserved characters (RFC 7636)",
                );
            }
            let record = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match proxy_repo::peek_auth_code(
                    conn.conn(),
                    &proxy_id,
                    code,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(repo::AuthCodeLookup::Active(r)) => r,
                    Ok(repo::AuthCodeLookup::GraceConflict) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code was recently used by a concurrent request",
                        );
                    }
                    Ok(repo::AuthCodeLookup::ReplayRevoked) => {
                        if let Err(err) = proxy_repo::consume_auth_code(
                            conn.conn(),
                            &proxy_id,
                            code,
                            now,
                            &state.runtime.token_pepper,
                        ) {
                            return oauth_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                &format!(
                                    "failed to consume replayed proxy authorization code: {err}"
                                ),
                            );
                        }
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Ok(repo::AuthCodeLookup::InvalidOrExpired) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };
            if !grant_targets_proxy(record.resource.as_deref(), &issuer) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "The authorized resource has changed.",
                );
            }
            if let Err(resp) =
                authenticate_proxy_token_client(&state, &proxy_id, &record.client_id, &creds, now)
            {
                return resp;
            }
            if let Err(resp) = validate_auth_code_redirect_and_pkce(&record, &form, verifier) {
                return resp;
            }
            let consumed = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match proxy_repo::consume_auth_code(
                    conn.conn(),
                    &proxy_id,
                    code,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "authorization code is invalid, expired, or already used",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };
            let audience = requested_resource
                .or(consumed.resource)
                .unwrap_or_else(|| issuer.clone());
            issue_proxy_token_pair(
                &state,
                &proxy_id,
                &issuer,
                &consumed.client_id,
                consumed.user_id,
                &audience,
                None,
                now,
            )
        }
        "refresh_token" => {
            let Some(raw_rt) = form
                .refresh_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            // AUD-21: peek read-only first so failed resource/client auth never burns an active refresh token.
            let record = {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                match proxy_repo::peek_refresh_token(
                    conn.conn(),
                    &proxy_id,
                    raw_rt,
                    now,
                    &state.runtime.token_pepper,
                ) {
                    Ok(repo::RefreshTokenLookup::Active(r)) => r,
                    Ok(repo::RefreshTokenLookup::GraceConflict) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token was recently rotated by a concurrent request",
                        );
                    }
                    Ok(repo::RefreshTokenLookup::ReplayRevoked) => {
                        if let Err(err) = proxy_repo::consume_refresh_token(
                            conn.conn(),
                            &proxy_id,
                            raw_rt,
                            now,
                            &state.runtime.token_pepper,
                        ) {
                            return oauth_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                &format!("failed to consume replayed proxy refresh token: {err}"),
                            );
                        }
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token is invalid, expired, or revoked",
                        );
                    }
                    Ok(repo::RefreshTokenLookup::InvalidOrExpired) => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token is invalid, expired, or revoked",
                        );
                    }
                    Err(e) => {
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            &e.to_string(),
                        );
                    }
                }
            };
            if !grant_targets_proxy(record.resource.as_deref(), &issuer) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "The authorized resource has changed.",
                );
            }
            if let Err(resp) =
                authenticate_proxy_token_client(&state, &proxy_id, &record.client_id, &creds, now)
            {
                return resp;
            }
            let audience = requested_resource
                .or(record.resource)
                .unwrap_or_else(|| issuer.clone());
            issue_proxy_token_pair(
                &state,
                &proxy_id,
                &issuer,
                &record.client_id,
                record.user_id,
                &audience,
                Some(raw_rt),
                now,
            )
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token",
        ),
    }
}

fn proxy_access_ttl_secs(rt: &ToolRuntime, proxy_id: &str) -> i64 {
    let conn = mcp_studio_core::lock(&rt.db);
    proxy_repo::get_oauth_config(conn.conn(), proxy_id)
        .ok()
        .flatten()
        .and_then(|c| c.access_token_ttl_secs)
        .filter(|&s| s >= 60)
        .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS)
}

#[allow(clippy::too_many_arguments)] // maps directly to RFC 6749 proxy token issuance claims & DB columns
fn issue_proxy_token_pair(
    state: &Arc<AppState>,
    proxy_id: &str,
    issuer: &str,
    client_id: &str,
    user_id: i64,
    audience: &str,
    rotate_from: Option<&str>,
    now: i64,
) -> Response {
    let mat = match load_or_create_signing_material_for(
        &state.runtime,
        SecretOwnerType::ProxyInstance,
        proxy_id,
        now,
    ) {
        Ok(m) => m,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e),
    };
    let access_ttl_secs = proxy_access_ttl_secs(&state.runtime, proxy_id);
    let refresh_ttl_ms = (access_ttl_secs.saturating_mul(1000)).max(DEFAULT_REFRESH_TOKEN_TTL_MS);
    let now_secs = now / 1000;
    let exp_secs = now_secs.saturating_add(access_ttl_secs);
    let jti = accounts::new_id();
    let aud_claim = if audience == issuer {
        json!(issuer)
    } else {
        json!([issuer, audience])
    };
    let claims = json!({
        "iss": issuer,
        "sub": format!("user:{user_id}:{client_id}"),
        "aud": aud_claim,
        "client_id": client_id,
        "proxy_id": proxy_id,
        "iat": now_secs,
        "exp": exp_secs,
        "jti": jti,
    });
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(mat.kid);
    let enc_key = EncodingKey::from_ec_der(&mat.pkcs8_der);
    let access_token = match encode(&header, &claims, &enc_key) {
        Ok(t) => t,
        Err(e) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("JWT signing failed: {e}"),
            );
        }
    };
    let refresh_token = accounts::new_token();
    let new_rt = repo::NewRefreshToken {
        raw_token: &refresh_token,
        workspace_id: proxy_id,
        client_id,
        user_id,
        scopes: &[],
        resource: Some(audience),
        expires_at: now.saturating_add(refresh_ttl_ms),
        now,
        pepper: &state.runtime.token_pepper,
    };
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Some(old_rt) = rotate_from {
            match proxy_repo::rotate_refresh_token_atomic(conn.conn(), proxy_id, old_rt, &new_rt) {
                Ok(repo::RefreshTokenLookup::Active(_)) => {}
                Ok(repo::RefreshTokenLookup::GraceConflict) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token was recently rotated by a concurrent request",
                    );
                }
                Ok(
                    repo::RefreshTokenLookup::ReplayRevoked
                    | repo::RefreshTokenLookup::InvalidOrExpired,
                ) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh_token is invalid, expired, or revoked",
                    );
                }
                Err(e) => {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &e.to_string(),
                    );
                }
            }
        } else if let Err(e) = proxy_repo::store_refresh_token(conn.conn(), &new_rt) {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &e.to_string(),
            );
        }
    }
    (
        StatusCode::OK,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": access_ttl_secs,
            "refresh_token": refresh_token,
        })),
    )
        .into_response()
}

pub async fn proxy_revoke_endpoint(
    State(state): State<SharedState>,
    proxy_id: String,
    body: Bytes,
) -> Response {
    let form: RevokeForm = parse_form_urlencoded(&body).unwrap_or_default();
    if let Some(tok) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let now = now_ms();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = proxy_repo::revoke_refresh_token(
            conn.conn(),
            &proxy_id,
            tok,
            now,
            &state.runtime.token_pepper,
        ) {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &e.to_string(),
            );
        }
    }
    (StatusCode::OK, Json(json!({ "revoked": true }))).into_response()
}

// ---------------------------------------------------------------- HTML / Form / Error helpers

fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "error": code,
            "error_description": description,
        })),
    )
        .into_response()
}

fn oauth_invalid_client(description: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [
            ("cache-control", "no-store"),
            ("pragma", "no-cache"),
            ("www-authenticate", r#"Basic realm="mcp-studio""#),
        ],
        Json(json!({
            "error": "invalid_client",
            "error_description": description,
        })),
    )
        .into_response()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn html_error(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}}.card{{max-width:440px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:1.5rem}}h1{{font-size:1.15rem;margin:0 0 .5rem;color:#f87171}}p{{color:#cbd5e1;font-size:.9rem;line-height:1.5;margin:0}}</style></head><body><div class="card"><h1>{}</h1><p>{}</p></div></body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    (status, Html(html)).into_response()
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

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_form_urlencoded<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ()> {
    let raw = std::str::from_utf8(body).map_err(|_| ())?;
    let mut map = serde_json::Map::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), Value::String(percent_decode(v)));
    }
    serde_json::from_value(Value::Object(map)).map_err(|_| ())
}

fn callback_url(base_uri: &str, params: &[(&str, &str)]) -> String {
    let sep = if base_uri.contains('?') { '&' } else { '?' };
    let mut url = String::from(base_uri);
    let mut first = true;
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        url.push(if first { sep } else { '&' });
        first = false;
        url.push_str(&percent_encode(k));
        url.push('=');
        url.push_str(&percent_encode(v));
    }
    url
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
    use http_body_util::BodyExt;
    use std::sync::Arc;

    fn std_base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn oauth_test_state() -> (SharedState, String, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-oauth-{}-{}",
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
        let ws = crate::auth::default_workspace().to_string();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = crate::config::Config::default();
        let state = crate::http::build_state(
            &cfg,
            "/tmp/mcp-studio-oauth-test",
            runtime.clone(),
            None,
            Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
        );
        let user_id = {
            let conn = mcp_studio_core::lock(&runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = 'oauth' WHERE id = ?1",
                    rusqlite::params![&ws],
                )
                .unwrap();
            let now = now_ms();
            accounts::create_user(conn.conn(), "tester", "Tester", "hash", now)
                .unwrap()
                .id
        };
        (state, ws, user_id)
    }

    fn register_dcr_and_code(
        state: &SharedState,
        ws: &str,
        user_id: i64,
        auth_method: &str,
        secret: Option<&str>,
    ) -> (String, String, String) {
        let now = now_ms();
        let secret_hash = secret.map(|s| repo::hash_token(s, &state.runtime.token_pepper));
        let verifier = "test-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
        let challenge = pkce_s256(verifier);
        let code = accounts::new_token();
        let expected_res = format!("{}/mcp", resource_base(state, ws));
        let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let client = repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: ws,
                client_name: "Test Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: auth_method,
                client_secret_hash: secret_hash.as_deref(),
                scopes: &["tools:read".to_string()],
                now,
            },
        )
        .unwrap();
        repo::store_auth_code(
            conn.conn(),
            &repo::NewAuthCode {
                raw_code: &code,
                workspace_id: ws,
                client_id: &client.client_id,
                user_id,
                redirect_uri: &cb_uri,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                scopes: &["tools:read".to_string()],
                resource: Some(&expected_res),
                expires_at: now + AUTH_CODE_TTL_MS,
                now,
                pepper: &state.runtime.token_pepper,
            },
        )
        .unwrap();
        (client.client_id, code, verifier.to_string())
    }

    async fn resp_json(res: Response) -> (StatusCode, HeaderMap, Value) {
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, json)
    }

    #[test]
    fn rfc8707_validate_target_resource_cases() {
        let expected = format!("{}://localhost/mcp", "https");
        let upper_default_port = format!("{}://LOCALHOST:443/mcp/", "HTTPS");
        let http_expected = format!("{}://localhost/mcp", "http");
        let http_port80 = format!("{}://localhost:80/mcp/", "http");
        assert_eq!(
            validate_target_resource(&expected, &expected).unwrap(),
            expected
        );
        assert_eq!(
            validate_target_resource(&upper_default_port, &expected).unwrap(),
            expected
        );
        assert_eq!(
            validate_target_resource(&http_port80, &http_expected).unwrap(),
            http_expected
        );
        assert!(validate_target_resource("", &expected).is_err());
        assert!(validate_target_resource("   ", &expected).is_err());
        assert!(validate_target_resource(&format!("{expected}#frag"), &expected).is_err());
        assert!(validate_target_resource(&format!("{expected}?foo=1"), &expected).is_err());
        assert!(
            validate_target_resource(&format!("{}://localhost/other", "https"), &expected).is_err()
        );
        assert!(
            validate_target_resource(&format!("{}://127.0.0.1/mcp", "https"), &expected).is_err()
        );
        assert!(
            validate_target_resource(&format!("{}://localhost/mcp", "ftp"), &expected).is_err()
        );
    }

    #[test]
    fn rfc6749_parse_client_credentials_basic_urlencoded_and_dual_auth() {
        let encoded = std_base64_encode(b"my+client%3Aid:sec%2Bret%3A1+2");
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Basic {encoded}").parse().unwrap());
        let form = TokenRequestForm::default();
        let creds = parse_client_credentials(&headers, &form).unwrap();
        assert_eq!(creds.method, ClientAuthUsed::Basic);
        assert_eq!(creds.client_id.as_deref(), Some("my client:id"));
        assert_eq!(creds.client_secret.as_deref(), Some("sec+ret:1 2"));

        let dual_form = TokenRequestForm {
            client_secret: Some("body-secret".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            parse_client_credentials(&headers, &dual_form),
            Err(ClientCredsError::InvalidRequest(_))
        ));

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            AUTHORIZATION,
            format!("Basic {}", std_base64_encode(b"no-colon"))
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            parse_client_credentials(&bad_headers, &TokenRequestForm::default()),
            Err(ClientCredsError::InvalidBasicHeader(_))
        ));
    }

    #[tokio::test]
    async fn token_endpoint_enforces_resource_and_auth_methods() {
        let (state, ws, user_id) = oauth_test_state();
        let base_mcp = format!("{}/mcp", resource_base(&state, &ws));

        for bad_res in [
            String::new(),
            format!("{base_mcp}#frag"),
            format!("{base_mcp}?x=1"),
            format!("{}/other", resource_base(&state, &ws)),
        ] {
            let body = format!(
                "grant_type=authorization_code&code=x&code_verifier=y&resource={}",
                percent_encode(&bad_res)
            );
            let res = token_endpoint(
                State(state.clone()),
                ws.clone(),
                HeaderMap::new(),
                Bytes::from(body),
            )
            .await;
            let (status, _, j) = resp_json(res).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "resource={bad_res}");
            assert_eq!(j["error"], "invalid_target", "resource={bad_res}");
        }

        let mut dual_headers = HeaderMap::new();
        dual_headers.insert(
            AUTHORIZATION,
            format!("Basic {}", std_base64_encode(b"cid:sec"))
                .parse()
                .unwrap(),
        );
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            dual_headers,
            Bytes::from("grant_type=authorization_code&code=x&code_verifier=y&client_secret=sec"),
        )
        .await;
        let (status, _, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(j["error"], "invalid_request");

        let secret_basic = "sec:with+special";
        let (cid_b, code_b1, ver_b1) = register_dcr_and_code(
            &state,
            &ws,
            user_id,
            "client_secret_basic",
            Some(secret_basic),
        );
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code_b1}&code_verifier={ver_b1}&client_id={cid_b}&client_secret={}",
                percent_encode(secret_basic)
            )),
        )
        .await;
        let (status, hdrs, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(j["error"], "invalid_client");
        assert_eq!(
            hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
            Some(r#"Basic realm="mcp-studio""#)
        );

        let (cid_b2, code_b2, ver_b2) = register_dcr_and_code(
            &state,
            &ws,
            user_id,
            "client_secret_basic",
            Some(secret_basic),
        );
        let pair = format!(
            "{}:{}",
            percent_encode(&cid_b2),
            percent_encode(secret_basic)
        );
        let mut basic_hdrs = HeaderMap::new();
        basic_hdrs.insert(
            AUTHORIZATION,
            format!("Basic {}", std_base64_encode(pair.as_bytes()))
                .parse()
                .unwrap(),
        );
        basic_hdrs.insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            basic_hdrs,
            Bytes::from(format!(
                "grant_type=authorization_code&code={code_b2}&code_verifier={ver_b2}"
            )),
        )
        .await;
        let (status, _, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::OK, "unexpected error: {j}");
        assert!(j["access_token"].as_str().is_some());

        let secret_post = "post-secret-123";
        let (cid_p, code_p, ver_p) = register_dcr_and_code(
            &state,
            &ws,
            user_id,
            "client_secret_post",
            Some(secret_post),
        );
        let mut post_basic_hdrs = HeaderMap::new();
        post_basic_hdrs.insert(
            AUTHORIZATION,
            format!(
                "Basic {}",
                std_base64_encode(format!("{cid_p}:{secret_post}").as_bytes())
            )
            .parse()
            .unwrap(),
        );
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            post_basic_hdrs,
            Bytes::from(format!(
                "grant_type=authorization_code&code={code_p}&code_verifier={ver_p}"
            )),
        )
        .await;
        let (status, hdrs, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(j["error"], "invalid_client");
        assert_eq!(
            hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
            Some(r#"Basic realm="mcp-studio""#)
        );

        let (cid_n, code_n, ver_n) = register_dcr_and_code(&state, &ws, user_id, "none", None);
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code_n}&code_verifier={ver_n}&client_id={cid_n}&client_secret=unexpected"
            )),
        )
        .await;
        let (status, hdrs, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(j["error"], "invalid_client");
        assert_eq!(
            hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
            Some(r#"Basic realm="mcp-studio""#)
        );
    }

    #[tokio::test]
    async fn aud20_aud21_default_one_year_custom_ttl_and_refresh_auth_before_consume() {
        let (state, ws, user_id) = oauth_test_state();
        let (cid, code, ver) = register_dcr_and_code(
            &state,
            &ws,
            user_id,
            "client_secret_post",
            Some("secret-xyz"),
        );

        // 1. Default OAuth access token TTL is 1 year (31_536_000 secs)
        let res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier={ver}&client_id={cid}&client_secret=secret-xyz"
            )),
        )
        .await;
        let (status, _, j) = resp_json(res).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(j["expires_in"], repo::DEFAULT_OAUTH_ACCESS_TTL_SECS);
        let rt1 = j["refresh_token"].as_str().unwrap().to_string();

        // 2. AUD-21: failed client auth during refresh_token grant MUST NOT consume rt1
        let bad_auth = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt1}&client_id={cid}&client_secret=wrong-secret"
            )),
        )
        .await;
        let (s_bad, _, j_bad) = resp_json(bad_auth).await;
        assert_eq!(s_bad, StatusCode::UNAUTHORIZED);
        assert_eq!(j_bad["error"], "invalid_client");

        // 3. Configure custom access_token_ttl_secs = 7200 and retry refresh with valid secret -> succeeds!
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            repo::upsert_oauth_config(
                conn.conn(),
                &repo::OAuthConfig {
                    workspace_id: ws.clone(),
                    issuer: String::new(),
                    client_id: None,
                    scopes: vec!["tools:read".to_string()],
                    audience: None,
                    resource: None,
                    pkce_required: true,
                    jwks_cache_ttl_ms: 600_000,
                    introspection: false,
                    access_token_ttl_secs: Some(7200),
                    updated_at: now_ms(),
                },
                now_ms(),
            )
            .unwrap();
        }
        let ok_refresh = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt1}&client_id={cid}&client_secret=secret-xyz"
            )),
        )
        .await;
        let (s_ok, _, j_ok) = resp_json(ok_refresh).await;
        assert_eq!(s_ok, StatusCode::OK);
        assert_eq!(j_ok["expires_in"], 7200);
        let rt2 = j_ok["refresh_token"].as_str().unwrap().to_string();
        assert_ne!(rt1, rt2);

        // 4. Concurrent refresh with rt1 inside grace window fails cleanly WITHOUT revoking rt2
        let grace_res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt1}&client_id={cid}&client_secret=secret-xyz"
            )),
        )
        .await;
        let (s_grace, _, _) = resp_json(grace_res).await;
        assert_eq!(s_grace, StatusCode::BAD_REQUEST);

        // rt2 is still valid and rotates cleanly to rt3
        let ok_rt2 = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt2}&client_id={cid}&client_secret=secret-xyz"
            )),
        )
        .await;
        let (s_rt2, _, _) = resp_json(ok_rt2).await;
        assert_eq!(s_rt2, StatusCode::OK);
    }

    fn oauth_state_with_config(cfg: crate::config::Config) -> (SharedState, String, i64, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-oauth-cfg-{}-{}",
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
        let ws = crate::auth::default_workspace().to_string();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let state = crate::http::build_state(
            &cfg,
            "/tmp/mcp-studio-oauth-cfg-test",
            runtime.clone(),
            None,
            Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
        );
        let now = now_ms();
        let (user_id, proxy_id) = {
            let conn = mcp_studio_core::lock(&runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = 'oauth' WHERE id = ?1",
                    rusqlite::params![&ws],
                )
                .unwrap();
            let uid = accounts::create_user(conn.conn(), "tester", "Tester", "hash", now)
                .unwrap()
                .id;
            let px = proxy_repo::create_proxy(
                conn.conn(),
                &proxy_repo::NewProxyInstance {
                    slug: Some("px-f26".into()),
                    title: "Proxy F26".into(),
                    description: String::new(),
                    host: "127.0.0.1".into(),
                    preferred_port: Some(19920),
                    target_url: "https://upstream.example/mcp".into(),
                    transport: "streamable".into(),
                    timeout_ms: proxy_repo::DEFAULT_TIMEOUT_MS,
                    allow_localhost_target: false,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            proxy_repo::set_auth_methods(
                conn.conn(),
                &px.id,
                &[proxy_repo::ProxyAuthMethod {
                    method: "oauth".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now,
                }],
                now,
            )
            .unwrap();
            (uid, px.id)
        };
        (state, ws, user_id, proxy_id)
    }

    fn register_proxy_dcr_and_code(
        state: &SharedState,
        proxy_id: &str,
        user_id: i64,
        auth_method: &str,
        secret: Option<&str>,
    ) -> (String, String, String) {
        let now = now_ms();
        let secret_hash = secret.map(|s| repo::hash_token(s, &state.runtime.token_pepper));
        let verifier = "proxy-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
        let challenge = pkce_s256(verifier);
        let code = accounts::new_token();
        let base = crate::proxy_hub::proxy_resource_base(state, proxy_id);
        let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let client = proxy_repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: proxy_id,
                client_name: "Test Proxy Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: auth_method,
                client_secret_hash: secret_hash.as_deref(),
                scopes: &[],
                now,
            },
        )
        .unwrap();
        proxy_repo::store_auth_code(
            conn.conn(),
            &repo::NewAuthCode {
                raw_code: &code,
                workspace_id: proxy_id,
                client_id: &client.client_id,
                user_id,
                redirect_uri: &cb_uri,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                scopes: &[],
                resource: Some(&base),
                expires_at: now + AUTH_CODE_TTL_MS,
                now,
                pepper: &state.runtime.token_pepper,
            },
        )
        .unwrap();
        (client.client_id, code, verifier.to_string())
    }

    #[tokio::test]
    async fn f26_consent_redirect_public_origin_and_missing_error() {
        let no_origin_cfg = crate::config::Config {
            control_plane_host: "0.0.0.0".into(),
            control_plane_public_origin: None,
            ..Default::default()
        };
        let (st_no, ws_no, uid_no, px_no) = oauth_state_with_config(no_origin_cfg);
        let (cid_ws, _, ver_ws) = register_dcr_and_code(&st_no, &ws_no, uid_no, "none", None);
        let (cid_px, _, ver_px) = register_proxy_dcr_and_code(&st_no, &px_no, uid_no, "none", None);

        let q_ws = AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid_ws),
            redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
            code_challenge: Some(pkce_s256(&ver_ws)),
            code_challenge_method: Some("S256".into()),
            ..Default::default()
        };
        let res_ws = authorize_get(State(st_no.clone()), ws_no.clone(), Query(q_ws)).await;
        assert_eq!(res_ws.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(mcp_studio_core::lock(&st_no.control.oauth_consents).is_empty());

        let q_px = AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid_px),
            redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
            code_challenge: Some(pkce_s256(&ver_px)),
            code_challenge_method: Some("S256".into()),
            ..Default::default()
        };
        let res_px = proxy_authorize_get(State(st_no.clone()), px_no.clone(), Query(q_px)).await;
        assert_eq!(res_px.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(mcp_studio_core::lock(&st_no.control.oauth_consents).is_empty());

        let pub_cfg = crate::config::Config {
            control_plane_host: "0.0.0.0".into(),
            control_plane_public_origin: Some("https://dash.example.com".into()),
            ..Default::default()
        };
        let (st_pub, ws_pub, uid_pub, px_pub) = oauth_state_with_config(pub_cfg);
        let (cid_ws2, _, ver_ws2) = register_dcr_and_code(&st_pub, &ws_pub, uid_pub, "none", None);
        let (cid_px2, _, ver_px2) =
            register_proxy_dcr_and_code(&st_pub, &px_pub, uid_pub, "none", None);

        let r_ws = authorize_get(
            State(st_pub.clone()),
            ws_pub,
            Query(AuthorizeQuery {
                response_type: Some("code".into()),
                client_id: Some(cid_ws2),
                redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
                code_challenge: Some(pkce_s256(&ver_ws2)),
                code_challenge_method: Some("S256".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(r_ws.status(), StatusCode::SEE_OTHER);
        assert!(
            r_ws.headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("https://dash.example.com/?consent=")
        );

        let r_px = proxy_authorize_get(
            State(st_pub.clone()),
            px_pub,
            Query(AuthorizeQuery {
                response_type: Some("code".into()),
                client_id: Some(cid_px2),
                redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
                code_challenge: Some(pkce_s256(&ver_px2)),
                code_challenge_method: Some("S256".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(r_px.status(), StatusCode::SEE_OTHER);
        assert!(
            r_px.headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("https://dash.example.com/?consent=")
        );
    }

    #[tokio::test]
    async fn f26_token_peek_preserves_code_and_grace_window_protects_refresh_token() {
        let (state, ws, uid, px) = oauth_state_with_config(crate::config::Config::default());

        // Workspace flow
        let (cid, code, ver) =
            register_dcr_and_code(&state, &ws, uid, "client_secret_post", Some("sec-1"));
        let wrong_secret = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier={ver}&client_id={cid}&client_secret=wrong"
            )),
        )
        .await;
        assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);

        let wrong_pkce = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier=wrong-pkce-verifier-0123456789abcdefghijklmnop&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        let (s_pkce, _, j_pkce) = resp_json(wrong_pkce).await;
        assert_eq!(s_pkce, StatusCode::BAD_REQUEST);
        assert_eq!(j_pkce["error"], "invalid_grant");
        assert_eq!(
            j_pkce["error_description"],
            "PKCE code_verifier verification failed"
        );

        let ok_res = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier={ver}&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        let (s_ok, _, j_ok) = resp_json(ok_res).await;
        assert_eq!(s_ok, StatusCode::OK);
        let rt = j_ok["refresh_token"].as_str().unwrap().to_string();

        // Retry within 30s grace window fails cleanly without revoking rt
        let grace_retry = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier={ver}&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        assert_eq!(grace_retry.status(), StatusCode::BAD_REQUEST);

        let rt_ok = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt}&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        let (s_rt, _, j_rt) = resp_json(rt_ok).await;
        assert_eq!(s_rt, StatusCode::OK);
        let rt2 = j_rt["refresh_token"].as_str().unwrap().to_string();

        // Backdate code used_at past grace window -> replay revokes rt2
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let old_used = now_ms() - repo::REFRESH_GRACE_WINDOW_MS - 5_000;
            conn.conn()
                .execute(
                    "UPDATE oauth_auth_codes SET used_at = ?1 WHERE workspace_id = ?2 AND client_id = ?3",
                    rusqlite::params![old_used, &ws, &cid],
                )
                .unwrap();
        }
        let late_replay = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier={ver}&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        assert_eq!(late_replay.status(), StatusCode::BAD_REQUEST);
        let rt2_after = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={rt2}&client_id={cid}&client_secret=sec-1"
            )),
        )
        .await;
        assert_eq!(rt2_after.status(), StatusCode::BAD_REQUEST);

        // Proxy flow
        let (pcid, pcode, pver) =
            register_proxy_dcr_and_code(&state, &px, uid, "client_secret_post", Some("psec-1"));
        let p_wrong = proxy_token_endpoint(
            State(state.clone()),
            px.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={pcode}&code_verifier={pver}&client_id={pcid}&client_secret=bad"
            )),
        )
        .await;
        assert_eq!(p_wrong.status(), StatusCode::UNAUTHORIZED);

        let p_ok = proxy_token_endpoint(
            State(state.clone()),
            px.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={pcode}&code_verifier={pver}&client_id={pcid}&client_secret=psec-1"
            )),
        )
        .await;
        let (ps_ok, _, pj_ok) = resp_json(p_ok).await;
        assert_eq!(ps_ok, StatusCode::OK);
        let prt = pj_ok["refresh_token"].as_str().unwrap().to_string();

        let p_grace = proxy_token_endpoint(
            State(state.clone()),
            px.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={pcode}&code_verifier={pver}&client_id={pcid}&client_secret=psec-1"
            )),
        )
        .await;
        assert_eq!(p_grace.status(), StatusCode::BAD_REQUEST);

        let prt_ok = proxy_token_endpoint(
            State(state.clone()),
            px.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={prt}&client_id={pcid}&client_secret=psec-1"
            )),
        )
        .await;
        assert_eq!(prt_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn f26_dcr_prunes_idle_clients_past_cap_and_rejects_active() {
        let (state, ws, uid, px) = oauth_state_with_config(crate::config::Config::default());
        let now = now_ms();
        let old_ts = now - DCR_IDLE_PRUNE_MS - 10_000;
        let cb = format!("{}://127.0.0.1:4321/cb", "http");
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            for i in 0..MAX_DCR_PER_WORKSPACE {
                let c = repo::create_dynamic_client(
                    conn.conn(),
                    &repo::NewDynamicOAuthClient {
                        workspace_id: &ws,
                        client_name: &format!("WS-{i}"),
                        redirect_uris: std::slice::from_ref(&cb),
                        grant_types: &["authorization_code".into()],
                        response_types: &["code".into()],
                        token_endpoint_auth_method: "none",
                        client_secret_hash: None,
                        scopes: &["tools:read".into()],
                        now: old_ts + i as i64,
                    },
                )
                .unwrap();
                if i > 0 {
                    repo::store_refresh_token(
                        conn.conn(),
                        &repo::NewRefreshToken {
                            raw_token: &format!("ws-rt-{i}"),
                            workspace_id: &ws,
                            client_id: &c.client_id,
                            user_id: uid,
                            scopes: &["tools:read".into()],
                            resource: None,
                            expires_at: now + 3_600_000,
                            now,
                            pepper: &state.runtime.token_pepper,
                        },
                    )
                    .unwrap();
                }

                let pc = proxy_repo::create_dynamic_client(
                    conn.conn(),
                    &repo::NewDynamicOAuthClient {
                        workspace_id: &px,
                        client_name: &format!("PX-{i}"),
                        redirect_uris: std::slice::from_ref(&cb),
                        grant_types: &["authorization_code".into()],
                        response_types: &["code".into()],
                        token_endpoint_auth_method: "none",
                        client_secret_hash: None,
                        scopes: &[],
                        now: old_ts + i as i64,
                    },
                )
                .unwrap();
                if i > 0 {
                    proxy_repo::store_refresh_token(
                        conn.conn(),
                        &repo::NewRefreshToken {
                            raw_token: &format!("px-rt-{i}"),
                            workspace_id: &px,
                            client_id: &pc.client_id,
                            user_id: uid,
                            scopes: &[],
                            resource: None,
                            expires_at: now + 3_600_000,
                            now,
                            pepper: &state.runtime.token_pepper,
                        },
                    )
                    .unwrap();
                }
            }
        }

        let payload =
            Bytes::from(json!({ "client_name": "New Client", "redirect_uris": [cb] }).to_string());
        let ws_reg = register_client(State(state.clone()), ws.clone(), payload.clone()).await;
        assert_eq!(ws_reg.status(), StatusCode::CREATED);
        let ws_full = register_client(State(state.clone()), ws.clone(), payload.clone()).await;
        assert_eq!(ws_full.status(), StatusCode::TOO_MANY_REQUESTS);

        let px_reg = proxy_register_client(State(state.clone()), px.clone(), payload.clone()).await;
        assert_eq!(px_reg.status(), StatusCode::CREATED);
        let px_full = proxy_register_client(State(state.clone()), px.clone(), payload).await;
        assert_eq!(px_full.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn f26_pkce_format_validation_enforced() {
        let (state, ws, uid, px) = oauth_state_with_config(crate::config::Config::default());
        let (cid, code, _) = register_dcr_and_code(&state, &ws, uid, "none", None);
        let (pcid, pcode, _) = register_proxy_dcr_and_code(&state, &px, uid, "none", None);

        for bad_challenge in [
            "short",
            &"a".repeat(129),
            "invalid+char/with=padding-012345678901234567",
        ] {
            let r_ws = authorize_get(
                State(state.clone()),
                ws.clone(),
                Query(AuthorizeQuery {
                    response_type: Some("code".into()),
                    client_id: Some(cid.clone()),
                    redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
                    code_challenge: Some(bad_challenge.into()),
                    code_challenge_method: Some("S256".into()),
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(r_ws.status(), StatusCode::BAD_REQUEST);

            let r_px = proxy_authorize_get(
                State(state.clone()),
                px.clone(),
                Query(AuthorizeQuery {
                    response_type: Some("code".into()),
                    client_id: Some(pcid.clone()),
                    redirect_uri: Some(format!("{}://127.0.0.1:4321/cb", "http")),
                    code_challenge: Some(bad_challenge.into()),
                    code_challenge_method: Some("S256".into()),
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(r_px.status(), StatusCode::BAD_REQUEST);
        }

        let bad_ver = token_endpoint(
            State(state.clone()),
            ws,
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&code_verifier=too_short&client_id={cid}"
            )),
        )
        .await;
        let (s_ver, _, j_ver) = resp_json(bad_ver).await;
        assert_eq!(s_ver, StatusCode::BAD_REQUEST);
        assert_eq!(j_ver["error"], "invalid_request");

        let bad_pver = proxy_token_endpoint(
            State(state),
            px,
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={pcode}&code_verifier=too_short&client_id={pcid}"
            )),
        )
        .await;
        let (s_pver, _, j_pver) = resp_json(bad_pver).await;
        assert_eq!(s_pver, StatusCode::BAD_REQUEST);
        assert_eq!(j_pver["error"], "invalid_request");
    }
}
