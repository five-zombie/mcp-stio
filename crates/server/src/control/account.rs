//! Control plane setup, authentication, account, MFA, and session endpoints.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_storage::accounts;

use super::{
    ApiError, ApiJson, LOGIN_MAX, LOGIN_WINDOW_MS, LOOPBACK_IP, MFA_REMEMBER_COOKIE, RequestHttps,
    SETUP_MAX, SETUP_WINDOW_MS, audit, audit_conn, check_setup_token, clear_cookie,
    clear_mfa_remember_cookie, cookie, create_session, invalid_credentials,
    issue_mfa_remember_cookie, json_with_cookie, json_with_cookies, load_user, map_err, now_ms,
    rate_limited, record_login_fail, require_csrf, session_cookie, session_from, user_json,
};

// ---------------------------------------------------------------- setup & auth

pub(super) async fn setup_status(
    State(state): State<SharedState>,
) -> Result<Json<Value>, ApiError> {
    let has = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::count_users(conn.conn()).map_err(|e| map_err(&state, &e))? > 0
    };
    Ok(Json(json!({
        "data": { "setup_required": !has, "setup_closed": has }
    })))
}

#[derive(Deserialize)]
pub(super) struct SetupBody {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
}

pub(super) async fn setup(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SetupBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();

    if !peer.ip().is_loopback() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_loopback_only",
            "setup can only be performed from loopback",
        ));
    }
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.setup_limit);
        lim.allow(&key, now, SETUP_WINDOW_MS, SETUP_MAX)
    } {
        return Err(rate_limited(SETUP_WINDOW_MS / 1000));
    }
    mcp_studio_core::lock(&state.control.setup_limit).record(&key, now);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if accounts::count_users(conn.conn()).map_err(|e| map_err(&state, &e))? > 0 {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_closed",
                "setup already completed",
            ));
        }
    }
    check_setup_token(&state, &headers, now)?;

    if !accounts::valid_username(body.username.trim()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid username (3-32, alphanumeric/_/-)",
        ));
    }
    if !accounts::valid_password(&body.password) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password must be at least 12 characters",
        ));
    }

    let pw = body.password.clone();
    let hash = tokio::task::spawn_blocking(move || accounts::hash_password(&pw))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?
        .map_err(|e| map_err(&state, &e))?;

    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::create_user(
            conn.conn(),
            body.username.trim(),
            body.display_name.trim(),
            &hash,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        // audit on the same path; an audit failure does not fail setup.
        let uid_s = u.id.to_string();
        if let Err(e) = accounts::insert_audit(
            conn.conn(),
            "system",
            None,
            "setup.complete",
            Some("user"),
            Some(&uid_s),
            Some(LOOPBACK_IP),
            "{}",
            now,
        ) {
            state
                .control
                .logger
                .error("audit setup failed", &[field("detail", &e.to_string())]);
        }
        u
    };

    // consume setup token (single use)
    {
        let mut s = mcp_studio_core::lock(&state.control.setup);
        s.token_hash = None;
        s.expires_at = 0;
    }

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    Ok(json_with_cookie(
        StatusCode::CREATED,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        Some(session_cookie(&token, is_https)),
    ))
}

#[derive(Deserialize)]
pub(super) struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
    #[serde(default)]
    remember_mfa: bool,
}

pub(super) async fn login(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<LoginBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.login);
        lim.allow(&key, now, LOGIN_WINDOW_MS, LOGIN_MAX)
    } {
        return Err(rate_limited(LOGIN_WINDOW_MS / 1000));
    }

    let stored = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(conn.conn(), body.username.trim())
            .map_err(|e| map_err(&state, &e))?
    };

    let Some((user_id, phash)) = stored else {
        // Dummy verification so response time matches the case where the username exists
        // (anti-enumeration via timing). The result is intentionally discarded.
        let pw = body.password.clone();
        let _timing = tokio::task::spawn_blocking(move || {
            accounts::verify_password(accounts::dummy_password_hash(), &pw)
        })
        .await;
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

    let (user, mfa_outcome, used_remembered_mfa) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found")
            })?;
        let has_webauthn = accounts::has_webauthn_credentials(conn.conn(), u.id)
            .map_err(|e| map_err(&state, &e))?;
        if u.mfa_enabled || has_webauthn {
            let has_otp = body.otp.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_rc = body
                .recovery_code
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let remembered = if !has_otp
                && !has_rc
                && let Some(raw_rem) = cookie(&headers, MFA_REMEMBER_COOKIE)
            {
                let rem_hash = accounts::token_hash(&raw_rem);
                accounts::verify_mfa_trusted_device(conn.conn(), u.id, &rem_hash, now)
                    .map_err(|e| map_err(&state, &e))?
            } else {
                false
            };
            if remembered {
                (u, None, true)
            } else {
                if !has_otp && !has_rc {
                    let msg = if has_webauthn {
                        "MFA verification required (TOTP code, recovery code, or passkey)"
                    } else {
                        "MFA verification code or recovery code required"
                    };
                    return Err(ApiError::new(StatusCode::UNAUTHORIZED, "mfa_required", msg));
                }
                if !u.mfa_enabled {
                    return Err(ApiError::new(
                        StatusCode::UNAUTHORIZED,
                        "mfa_required",
                        "Passkey verification required for this account",
                    ));
                }
                match accounts::verify_login_mfa(
                    conn.conn(),
                    &state.runtime.master_key.key,
                    u.id,
                    body.otp.as_deref(),
                    body.recovery_code.as_deref(),
                    now,
                ) {
                    Ok(outcome) => (u, Some(outcome), false),
                    Err(accounts::AccountError::InvalidMfaCode) => {
                        let uid_s = u.id.to_string();
                        audit_conn(
                            &state.control.logger,
                            conn.conn(),
                            "user",
                            Some(&uid_s),
                            "login.mfa_failed",
                            now,
                        );
                        drop(conn);
                        record_login_fail(&state, &key, now);
                        return Err(ApiError::new(
                            StatusCode::UNAUTHORIZED,
                            "invalid_mfa_code",
                            "invalid MFA code or recovery code",
                        ));
                    }
                    Err(e) => return Err(map_err(&state, &e)),
                }
            }
        } else {
            (u, None, false)
        }
    };

    mcp_studio_core::lock(&state.control.login).clear(&key);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid_s = user.id.to_string();
        let action = if used_remembered_mfa {
            "login.success_remembered_mfa"
        } else {
            match mfa_outcome {
                Some(accounts::MfaVerifyOutcome::RecoveryCode) => "login.success_recovery_code",
                _ => "login.success",
            }
        };
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            action,
            now,
        );
    };

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    let mut cookies = vec![session_cookie(&token, is_https)];
    if body.remember_mfa && mfa_outcome.is_some() {
        cookies.push(issue_mfa_remember_cookie(&state, user.id, now, is_https)?);
    }
    Ok(json_with_cookies(
        StatusCode::OK,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        &cookies,
    ))
}

pub(super) async fn logout(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_session(conn.conn(), auth.user_id, &hex::encode(&th))
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "logout",
            now,
        );
    }
    Ok(json_with_cookie(
        StatusCode::NO_CONTENT,
        json!({}),
        Some(clear_cookie(is_https)),
    ))
}

pub(super) async fn logout_all(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_all_sessions(conn.conn(), auth.user_id, None)
            .map_err(|e| map_err(&state, &e))?;
        accounts::delete_mfa_trusted_devices_for_user(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "logout_all",
            now,
        );
    }
    Ok(json_with_cookies(
        StatusCode::NO_CONTENT,
        json!({}),
        &[clear_cookie(is_https), clear_mfa_remember_cookie(is_https)],
    ))
}

pub(super) async fn me(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, _auth) = session_from(&state, &headers, now)?;
    // The guard validated this Host and resolved HTTPS from a trusted proxy.
    // Remember the origin actually used by this operator (localhost and
    // 127.0.0.1 have different cookie jars even when they share a listener).
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let scheme = if is_https { "https" } else { "http" };
        *mcp_studio_core::lock(&state.control.dashboard_origin) =
            Some(format!("{scheme}://{host}"));
    }
    // CSRF rotation: the raw value is sent once, the DB stores only the hash.
    let csrf = accounts::new_token();
    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::rotate_csrf(conn.conn(), &th, &accounts::token_hash(&csrf))
            .map_err(|e| map_err(&state, &e))?;
        accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    Ok(Json(json!({
        "data": { "user": user_json(&user), "csrf_token": csrf }
    }))
    .into_response())
}

// ---------------------------------------------------------------- accounts & sessions

pub(super) async fn account_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    let user = load_user(&state, auth.user_id)?;
    Ok(Json(json!({ "data": { "user": user_json(&user) } })).into_response())
}

#[derive(Deserialize)]
pub(super) struct AccountPatch {
    display_name: String,
}

pub(super) async fn account_patch(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AccountPatch>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "display_name must not be empty",
        ));
    }
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::update_display_name(conn.conn(), &body.display_name, now)
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.update",
            now,
        );
    }
    let user = load_user(&state, auth.user_id)?;
    Ok(Json(json!({ "data": { "user": user_json(&user) } })).into_response())
}

#[derive(Deserialize)]
pub(super) struct PasswordBody {
    current_password: String,
    new_password: String,
}

pub(super) async fn account_password(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PasswordBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    if !accounts::valid_password(&body.new_password) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password must be at least 12 characters",
        ));
    }

    let phash = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(
            conn.conn(),
            &load_user(&state, auth.user_id)?.username,
        )
        .map_err(|e| map_err(&state, &e))?
        .map(|(_, h)| h)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    let current = body.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &current))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        return Err(invalid_credentials());
    }

    let np = body.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || accounts::hash_password(&np))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?
        .map_err(|e| map_err(&state, &e))?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::update_password(conn.conn(), &new_hash, now).map_err(|e| map_err(&state, &e))?;
        // revoke other sessions and remembered MFA devices, keep the current session
        accounts::delete_all_sessions(conn.conn(), auth.user_id, Some(&th))
            .map_err(|e| map_err(&state, &e))?;
        accounts::delete_mfa_trusted_devices_for_user(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.password",
            now,
        );
    }
    Ok(Json(json!({ "data": { "ok": true } })).into_response())
}

// ---------------------------------------------------------------- TOTP MFA (F17: T-17.1)

fn mfa_status_json(st: &accounts::MfaStatus) -> Value {
    json!({
        "enabled": st.enabled,
        "enrolled_at": st.enrolled_at,
        "pending": st.pending,
        "recovery_codes_remaining": st.recovery_codes_remaining,
    })
}

pub(super) async fn account_mfa_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let st = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?
    };
    Ok(Json(json!({ "data": mfa_status_json(&st) })).into_response())
}

fn build_totp_qr_data_uri(otpauth_uri: &str) -> Result<String, ApiError> {
    let code = qrcode::QrCode::new(otpauth_uri.as_bytes()).map_err(|e| {
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mfa_qr_error",
            format!("failed to encode TOTP QR code: {e}"),
        )
    })?;
    let svg = code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build();
    let b64 = crate::tools::encode_base64_rfc4648(svg.as_bytes());
    Ok(format!("data:image/svg+xml;base64,{b64}"))
}

pub(super) async fn account_mfa_enroll_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let started = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::start_mfa_enrollment(
            conn.conn(),
            &state.runtime.master_key.key,
            "MCP Studio",
            now,
        )
        .map_err(|e| map_err(&state, &e))?
    };
    let qr_svg_data_uri = build_totp_qr_data_uri(&started.otpauth_uri)?;
    Ok(Json(json!({
        "data": {
            "secret_base32": started.secret_base32,
            "otpauth_uri": started.otpauth_uri,
            "qr_svg_data_uri": qr_svg_data_uri,
            "digits": 6,
            "period": accounts::TOTP_PERIOD_SECS,
            "algorithm": "SHA1",
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct MfaConfirmBody {
    code: String,
}

pub(super) async fn account_mfa_enroll_confirm(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaConfirmBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (recovery_codes, status) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let codes = accounts::confirm_mfa_enrollment(
            conn.conn(),
            &state.runtime.master_key.key,
            &body.code,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        let st = accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?;
        (codes, st)
    };
    Ok(Json(json!({
        "data": {
            "status": mfa_status_json(&status),
            "recovery_codes": recovery_codes,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct MfaRegenerateBody {
    otp: String,
}

pub(super) async fn account_mfa_recovery_regenerate(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaRegenerateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (recovery_codes, status) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let codes = accounts::regenerate_recovery_codes(
            conn.conn(),
            &state.runtime.master_key.key,
            &body.otp,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        let st = accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?;
        (codes, st)
    };
    Ok(Json(json!({
        "data": {
            "status": mfa_status_json(&status),
            "recovery_codes": recovery_codes,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct MfaDisableBody {
    current_password: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

pub(super) async fn account_mfa_disable(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaDisableBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let phash = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(
            conn.conn(),
            &load_user(&state, auth.user_id)?.username,
        )
        .map_err(|e| map_err(&state, &e))?
        .map(|(_, h)| h)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    let current = body.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &current))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        return Err(invalid_credentials());
    }

    let status = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::disable_mfa(
            conn.conn(),
            &state.runtime.master_key.key,
            body.otp.as_deref(),
            body.recovery_code.as_deref(),
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        accounts::delete_mfa_trusted_devices_for_user(conn.conn(), auth.user_id)
            .map_err(|e| map_err(&state, &e))?;
        accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?
    };
    Ok(Json(json!({ "data": mfa_status_json(&status) })).into_response())
}

pub(super) async fn sessions_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    let current = hex::encode(&th);
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::list_sessions(conn.conn(), auth.user_id).map_err(|e| map_err(&state, &e))?
    };
    let data: Vec<Value> = list
        .into_iter()
        .map(|s| {
            json!({
                "id_hash_hex": s.id_hash_hex,
                "created_at": s.created_at,
                "last_seen": s.last_seen,
                "expires_at": s.expires_at,
                "ip": s.ip,
                "user_agent": s.user_agent,
                "current": s.id_hash_hex == current,
            })
        })
        .collect();
    Ok(Json(json!({ "data": data })).into_response())
}

pub(super) async fn session_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_session(conn.conn(), auth.user_id, &id).map_err(|e| map_err(&state, &e))?
    };
    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    }
    Ok(Json(json!({ "data": { "ok": true } })).into_response())
}
