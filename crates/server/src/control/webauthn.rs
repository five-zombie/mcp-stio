//! Control plane WebAuthn / Passkey registration, management, and login 2FA endpoints.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_storage::accounts;

use super::{
    ApiError, ApiJson, LOGIN_MAX, LOGIN_WINDOW_MS, RequestHttps, audit, audit_conn, create_session,
    invalid_credentials, issue_mfa_remember_cookie, json_with_cookies, map_err, now_ms,
    rate_limited, record_login_fail, require_csrf, session_cookie, session_from, user_json,
};

const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;
const MAX_PENDING_CHALLENGES: usize = 64;

type PendingRegEntry = (PasskeyRegistration, i64, i64, String, String);
type PendingAuthEntry = (PasskeyAuthentication, i64, i64, String);

#[derive(Default)]
pub struct WebauthnStateStore {
    registrations: HashMap<String, PendingRegEntry>,
    authentications: HashMap<String, PendingAuthEntry>,
}

impl WebauthnStateStore {
    fn prune_expired(&mut self, now: i64, is_reg: bool) {
        if is_reg {
            self.registrations.retain(|_, v| v.2 > now);
        } else {
            self.authentications.retain(|_, v| v.2 > now);
        }
    }

    fn insert_registration(
        &mut self,
        state_id: String,
        reg: PasskeyRegistration,
        user_id: i64,
        label: String,
        rp_id: String,
        now: i64,
    ) {
        self.prune_expired(now, true);
        if self.registrations.len() >= MAX_PENDING_CHALLENGES
            && let Some(oldest) = self
                .registrations
                .iter()
                .min_by_key(|(_, v)| v.2)
                .map(|(k, _)| k.clone())
        {
            self.registrations.remove(&oldest);
        }
        self.registrations.insert(
            state_id,
            (
                reg,
                user_id,
                now.saturating_add(CHALLENGE_TTL_MS),
                label,
                rp_id,
            ),
        );
    }

    fn take_registration(&mut self, state_id: &str, now: i64) -> Option<PendingRegEntry> {
        self.prune_expired(now, true);
        self.registrations.remove(state_id)
    }

    fn insert_authentication(
        &mut self,
        state_id: String,
        auth: PasskeyAuthentication,
        user_id: i64,
        rp_id: String,
        now: i64,
    ) {
        self.prune_expired(now, false);
        if self.authentications.len() >= MAX_PENDING_CHALLENGES
            && let Some(oldest) = self
                .authentications
                .iter()
                .min_by_key(|(_, v)| v.2)
                .map(|(k, _)| k.clone())
        {
            self.authentications.remove(&oldest);
        }
        self.authentications.insert(
            state_id,
            (auth, user_id, now.saturating_add(CHALLENGE_TTL_MS), rp_id),
        );
    }

    fn take_authentication(&mut self, state_id: &str, now: i64) -> Option<PendingAuthEntry> {
        self.prune_expired(now, false);
        self.authentications.remove(state_id)
    }
}

fn user_uuid(user_id: i64) -> Uuid {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&user_id.to_be_bytes());
    bytes[8..].copy_from_slice(b"mcp-ctrl");
    Uuid::from_bytes(bytes)
}

fn build_webauthn_for_request(
    state: &SharedState,
    headers: &HeaderMap,
    is_https: bool,
) -> Result<(Webauthn, String), ApiError> {
    let origin_str = if let Some(pub_origin) = state
        .control
        .instance
        .control_plane_public_origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        pub_origin.to_string()
    } else if let Some(origin_hdr) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        origin_hdr.trim().to_string()
    } else if let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let scheme = if is_https { "https" } else { "http" };
        format!("{scheme}://{}", host_hdr.trim())
    } else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "webauthn_origin_unsupported",
            "missing Origin or Host header for WebAuthn verification",
        ));
    };

    let rp_origin = Url::parse(&origin_str).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "webauthn_origin_unsupported",
            "invalid origin URL for WebAuthn",
        )
    })?;
    let Some(host) = rp_origin.host_str() else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "webauthn_origin_unsupported",
            "origin must include a hostname for WebAuthn",
        ));
    };
    if host.parse::<IpAddr>().is_ok() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "webauthn_origin_unsupported",
            "WebAuthn requires http://localhost:<port> or an HTTPS domain name (raw IP addresses such as 127.0.0.1 are rejected by browsers)",
        ));
    }
    if rp_origin.scheme() != "https" && !host.eq_ignore_ascii_case("localhost") {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "webauthn_origin_unsupported",
            "WebAuthn requires HTTPS or http://localhost:<port>",
        ));
    }
    let rp_id = host.to_ascii_lowercase();
    let webauthn = WebauthnBuilder::new(&rp_id, &rp_origin)
        .map_err(|e| {
            ApiError::owned(
                StatusCode::UNPROCESSABLE_ENTITY,
                "webauthn_origin_unsupported",
                format!("invalid WebAuthn RP configuration: {e}"),
            )
        })?
        .rp_name("MCP Studio")
        .build()
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webauthn_error",
                format!("failed to build WebAuthn verifier: {e}"),
            )
        })?;
    Ok((webauthn, rp_id))
}

fn load_passkeys_for_rp(
    conn: &rusqlite::Connection,
    user_id: i64,
    rp_id: &str,
) -> Result<(Vec<Passkey>, Vec<accounts::WebauthnCredentialRecord>), ApiError> {
    let all = accounts::list_webauthn_credentials(conn, user_id).map_err(|e| {
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let mut passkeys = Vec::new();
    let mut matching = Vec::new();
    for rec in all {
        if rec.rp_id != rp_id {
            continue;
        }
        let pk: Passkey = serde_json::from_str(&rec.passkey_json).map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webauthn_error",
                format!("stored passkey could not be parsed: {e}"),
            )
        })?;
        passkeys.push(pk);
        matching.push(rec);
    }
    Ok((passkeys, matching))
}

pub(super) async fn webauthn_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    let records = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::list_webauthn_credentials(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?
    };
    let items: Vec<_> = records
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "label": r.label,
                "rp_id": r.rp_id,
                "created_at": r.created_at,
                "last_used_at": r.last_used_at,
            })
        })
        .collect();
    Ok(Json(json!({ "data": { "items": items } })).into_response())
}

#[derive(Deserialize)]
pub(super) struct WebauthnRegisterStartBody {
    #[serde(default)]
    label: String,
}

pub(super) async fn webauthn_register_start(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebauthnRegisterStartBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (webauthn, rp_id) = build_webauthn_for_request(&state, &headers, is_https)?;

    let (user, existing_passkeys) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found")
            })?;
        let (pks, _) = load_passkeys_for_rp(conn.conn(), u.id, &rp_id)?;
        (u, pks)
    };
    let exclude = if existing_passkeys.is_empty() {
        None
    } else {
        Some(
            existing_passkeys
                .into_iter()
                .map(|pk| pk.cred_id().clone())
                .collect(),
        )
    };

    let (ccr, reg_state) = webauthn
        .start_passkey_registration(
            user_uuid(user.id),
            &user.username,
            &user.display_name,
            exclude,
        )
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webauthn_error",
                format!("failed to start passkey registration: {e}"),
            )
        })?;
    let state_id = accounts::new_token();
    let label = body.label.trim().to_string();
    if label.chars().count() > 80 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_params",
            "passkey label must be at most 80 characters",
        ));
    }
    mcp_studio_core::lock(&state.control.webauthn_states).insert_registration(
        state_id.clone(),
        reg_state,
        user.id,
        label,
        rp_id.clone(),
        now,
    );
    Ok(Json(json!({
        "data": {
            "state_id": state_id,
            "rp_id": rp_id,
            "options": ccr,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct WebauthnRegisterFinishBody {
    state_id: String,
    credential: RegisterPublicKeyCredential,
}

pub(super) async fn webauthn_register_finish(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebauthnRegisterFinishBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (webauthn, rp_id) = build_webauthn_for_request(&state, &headers, is_https)?;

    let Some((reg_state, user_id, _exp, label, stored_rp_id)) =
        mcp_studio_core::lock(&state.control.webauthn_states)
            .take_registration(&body.state_id, now)
    else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "webauthn_state_invalid",
            "registration challenge missing or expired",
        ));
    };
    if user_id != auth.user_id || stored_rp_id != rp_id {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "webauthn_state_mismatch",
            "registration challenge does not match session or origin",
        ));
    }

    let passkey = webauthn
        .finish_passkey_registration(&body.credential, &reg_state)
        .map_err(|e| {
            ApiError::owned(
                StatusCode::UNAUTHORIZED,
                "webauthn_verification_failed",
                format!("passkey verification failed: {e}"),
            )
        })?;
    let cred_id_hex = hex::encode(passkey.cred_id().as_slice());
    let passkey_json = serde_json::to_string(&passkey).map_err(|e| {
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "webauthn_error",
            format!("failed to serialize passkey: {e}"),
        )
    })?;

    let saved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rec = accounts::insert_webauthn_credential(
            conn.conn(),
            auth.user_id,
            &cred_id_hex,
            &label,
            &passkey_json,
            &rp_id,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.webauthn_registered",
            now,
        );
        rec
    };

    Ok(Json(json!({
        "data": {
            "id": saved.id,
            "label": saved.label,
            "rp_id": saved.rp_id,
            "created_at": saved.created_at,
            "last_used_at": saved.last_used_at,
        }
    }))
    .into_response())
}

pub(super) async fn webauthn_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let deleted = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ok = accounts::delete_webauthn_credential(conn.conn(), auth.user_id, &id)
            .map_err(|e| map_err(&state, &e))?;
        if ok {
            let uid_s = auth.user_id.to_string();
            audit_conn(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "account.webauthn_deleted",
                now,
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "passkey not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub(super) struct WebauthnLoginStartBody {
    username: String,
    password: String,
}

pub(super) async fn webauthn_login_start(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebauthnLoginStartBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.login);
        lim.allow(&key, now, LOGIN_WINDOW_MS, LOGIN_MAX)
    } {
        return Err(rate_limited(LOGIN_WINDOW_MS / 1000));
    }

    let (webauthn, rp_id) = build_webauthn_for_request(&state, &headers, is_https)?;
    let stored = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(conn.conn(), body.username.trim())
            .map_err(|e| map_err(&state, &e))?
    };
    let Some((user_id, phash)) = stored else {
        record_login_fail(&state, &key, now);
        return Err(invalid_credentials());
    };
    let pw = body.password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &pw))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        record_login_fail(&state, &key, now);
        audit(
            &state,
            "user",
            Some(&user_id.to_string()),
            "login.failed",
            now,
        );
        return Err(invalid_credentials());
    }

    let passkeys = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let (pks, _) = load_passkeys_for_rp(conn.conn(), user_id, &rp_id)?;
        pks
    };
    if passkeys.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "webauthn_not_enrolled",
            "no passkey is enrolled for this origin",
        ));
    }
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webauthn_error",
                format!("failed to start passkey authentication: {e}"),
            )
        })?;
    let state_id = accounts::new_token();
    mcp_studio_core::lock(&state.control.webauthn_states).insert_authentication(
        state_id.clone(),
        auth_state,
        user_id,
        rp_id,
        now,
    );
    Ok(Json(json!({
        "data": {
            "state_id": state_id,
            "options": rcr,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct WebauthnLoginFinishBody {
    state_id: String,
    credential: PublicKeyCredential,
    #[serde(default)]
    remember_mfa: bool,
}

pub(super) async fn webauthn_login_finish(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WebauthnLoginFinishBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.login);
        lim.allow(&key, now, LOGIN_WINDOW_MS, LOGIN_MAX)
    } {
        return Err(rate_limited(LOGIN_WINDOW_MS / 1000));
    }

    let (webauthn, rp_id) = build_webauthn_for_request(&state, &headers, is_https)?;
    let Some((auth_state, user_id, _exp, stored_rp_id)) =
        mcp_studio_core::lock(&state.control.webauthn_states)
            .take_authentication(&body.state_id, now)
    else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "webauthn_state_invalid",
            "authentication challenge missing or expired",
        ));
    };
    if stored_rp_id != rp_id {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "webauthn_state_mismatch",
            "authentication challenge does not match origin",
        ));
    }

    let auth_result = webauthn
        .finish_passkey_authentication(&body.credential, &auth_state)
        .map_err(|e| {
            record_login_fail(&state, &key, now);
            state.control.logger.warn(
                "webauthn authentication failed",
                &[field("error", &e.to_string())],
            );
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "webauthn_verification_failed",
                "passkey verification failed",
            )
        })?;

    let cred_id_hex = hex::encode(auth_result.cred_id().as_slice());
    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let (_, matching) = load_passkeys_for_rp(conn.conn(), user_id, &rp_id)?;
        if let Some(rec) = matching
            .into_iter()
            .find(|r| r.credential_id == cred_id_hex)
        {
            let mut pk: Passkey = serde_json::from_str(&rec.passkey_json).map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.error(
                    "failed to deserialize webauthn passkey for counter update",
                    &[field("error", &e.to_string())],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "webauthn_error",
                    "failed to update passkey counter",
                )
            })?;
            pk.update_credential(&auth_result);
            let updated_json = serde_json::to_string(&pk).map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.error(
                    "failed to serialize webauthn passkey for counter update",
                    &[field("error", &e.to_string())],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "webauthn_error",
                    "failed to update passkey counter",
                )
            })?;
            accounts::update_webauthn_credential_after_auth(
                conn.conn(),
                &cred_id_hex,
                &updated_json,
                now,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.error(
                    "failed to update webauthn credential counter",
                    &[field("error", &e.to_string())],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "webauthn_error",
                    "failed to update passkey counter",
                )
            })?;
        }
        let u = accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found")
            })?;
        let uid_s = u.id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "login.success_webauthn",
            now,
        );
        u
    };

    mcp_studio_core::lock(&state.control.login).clear(&key);
    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    let mut cookies = vec![session_cookie(&token, is_https)];
    if body.remember_mfa {
        cookies.push(issue_mfa_remember_cookie(&state, user.id, now, is_https)?);
    }
    Ok(json_with_cookies(
        StatusCode::OK,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        &cookies,
    ))
}
