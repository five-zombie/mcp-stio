//! OAuth 2.1 Token Exchange, Refresh Rotation (`POST /oauth/token`), and Revocation (`POST /oauth/revoke`).

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Deserialize;
use serde_json::json;

use super::helpers::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_MS, base64url_or_std_decode,
    canonicalize_http_uri, load_or_create_signing_material, now_ms, oauth_error,
    oauth_invalid_client, parse_form_urlencoded, percent_decode, record_oauth_db_error,
    valid_pkce_param, validate_auth_code_redirect_and_pkce, validate_target_resource,
};
use super::metadata::workspace_oauth_enabled;
use crate::http::{AppState, SharedState, resource_base};
use crate::tools::ToolRuntime;
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as repo;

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
pub(super) enum ClientAuthUsed {
    Basic,
    Post,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClientCredentials {
    pub(super) client_id: Option<String>,
    pub(super) client_secret: Option<String>,
    pub(super) method: ClientAuthUsed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClientCredsError {
    InvalidRequest(&'static str),
    InvalidBasicHeader(&'static str),
}

pub(super) fn parse_client_credentials(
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
    let dcr = match repo::get_dynamic_client(conn.conn(), workspace_id, expected_client_id) {
        Ok(v) => v,
        Err(e) => {
            let msg = record_oauth_db_error(
                state,
                "failed to load OAuth dynamic client",
                "workspace_id",
                workspace_id,
                e,
            );
            return Err(oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &msg,
            ));
        }
    };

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

        match repo::verify_dynamic_client_secret(
            conn.conn(),
            workspace_id,
            expected_client_id,
            creds.client_secret.as_deref(),
            &state.runtime.token_pepper,
        ) {
            Ok(true) => {}
            Ok(false) => {
                return Err(oauth_invalid_client("client authentication failed"));
            }
            Err(e) => {
                let msg = record_oauth_db_error(
                    state,
                    "failed to verify OAuth dynamic client secret",
                    "workspace_id",
                    workspace_id,
                    e,
                );
                return Err(oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &msg,
                ));
            }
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
    match workspace_oauth_enabled(&state, &workspace_id) {
        Ok(true) => {}
        Ok(false) => {
            return oauth_error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "OAuth is not enabled on this workspace",
            );
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            );
        }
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
    let issuer = match resource_base(&state, &workspace_id) {
        Ok(b) => b,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            );
        }
    };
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
                consumed.single_session,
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
                record.single_session,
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

fn workspace_access_ttl_secs(rt: &ToolRuntime, workspace_id: &str) -> Result<i64, String> {
    let conn = mcp_studio_core::lock(&rt.db);
    let ttl = repo::get_oauth_config(conn.conn(), workspace_id)
        .map_err(|e| {
            rt.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load workspace OAuth config for token TTL: {e}")
        })?
        .and_then(|c| c.access_token_ttl_secs)
        .filter(|&s| s >= 60)
        .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS);
    Ok(ttl)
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
    single_session: bool,
    rotate_from: Option<&str>,
    now: i64,
) -> Response {
    let mat = match load_or_create_signing_material(&state.runtime, workspace_id, now) {
        Ok(m) => m,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e),
    };

    let access_ttl_secs = match workspace_access_ttl_secs(&state.runtime, workspace_id) {
        Ok(ttl) => ttl,
        Err(e) => {
            state.control.logger.warn(
                "failed to load workspace OAuth config for token TTL",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("error", &e),
                ],
            );
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e);
        }
    };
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
        "single_session": single_session,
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
        single_session,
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
