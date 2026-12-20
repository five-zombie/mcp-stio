//! Standalone Proxy Hub built-in OAuth 2.1 Authorization Server + RFC 7591 DCR
//! endpoints (edge authentication only; no MCP tool scopes).

use super::*;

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

pub(super) fn origin_of(uri: &str) -> Option<String> {
    let canon = canonicalize_http_uri(uri).ok()?;
    let (scheme, rest) = canon.split_once("://")?;
    let authority = rest.split('/').next()?;
    Some(format!("{scheme}://{authority}"))
}

pub(super) fn validate_proxy_resource(raw: &str, base: &str) -> Result<String, &'static str> {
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

pub(super) fn validate_proxy_authorize_client(
    state: &AppState,
    proxy_id: &str,
    client_id: &str,
    redirect_uri: &str,
) -> Result<String, ClientLookupError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let dcr = proxy_repo::get_dynamic_client(conn.conn(), proxy_id, client_id).map_err(|e| {
        let _msg = record_oauth_db_error(
            state,
            "failed to load proxy OAuth dynamic client",
            "proxy_id",
            proxy_id,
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
        return Ok(label);
    }
    let cfg = proxy_repo::get_oauth_config(conn.conn(), proxy_id).map_err(|e| {
        let _msg = record_oauth_db_error(
            state,
            "failed to load proxy OAuth config for client validation",
            "proxy_id",
            proxy_id,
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
        return Ok(client_id.to_string());
    }
    Err(ClientLookupError::Invalid(
        "unknown client_id for this proxy",
    ))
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
    let dcr = match proxy_repo::get_dynamic_client(conn.conn(), proxy_id, expected_client_id) {
        Ok(v) => v,
        Err(e) => {
            let msg = record_oauth_db_error(
                state,
                "failed to load proxy OAuth dynamic client",
                "proxy_id",
                proxy_id,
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
            _ => return Err(oauth_invalid_client("unsupported client auth method")),
        }
        match proxy_repo::verify_dynamic_client_secret(
            conn.conn(),
            proxy_id,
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
                    "failed to verify proxy OAuth dynamic client secret",
                    "proxy_id",
                    proxy_id,
                    e,
                );
                return Err(oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &msg,
                ));
            }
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

pub(crate) fn proxy_supported_oauth_scopes(
    rt: &ToolRuntime,
    proxy_id: &str,
) -> Result<Vec<String>, String> {
    let conn = mcp_studio_core::lock(&rt.db);
    let is_coordinated = proxy_repo::get_proxy(conn.conn(), proxy_id)
        .map_err(|e| {
            rt.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load proxy instance for OAuth scopes: {e}")
        })?
        .is_some_and(|p| p.mcp_mode == proxy_repo::MCP_MODE_COORDINATED);
    if !is_coordinated {
        return Ok(Vec::new());
    }
    let configured = proxy_repo::get_oauth_config(conn.conn(), proxy_id)
        .map_err(|e| {
            rt.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load proxy OAuth config for scopes: {e}")
        })?
        .map(|c| c.scopes)
        .unwrap_or_default();
    if !configured.is_empty() {
        Ok(configured)
    } else {
        Ok(proxy_repo::PROXY_AGENT_SUPPORT_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect())
    }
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
    let scopes_supported = match proxy_supported_oauth_scopes(&state.runtime, &proxy_id) {
        Ok(s) => s,
        Err(e) => {
            state.control.logger.warn(
                "failed to load proxy OAuth supported scopes",
                &[
                    crate::logging::field("proxy_id", &proxy_id),
                    crate::logging::field("error", &e),
                ],
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
            )
                .into_response();
        }
    };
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
            "scopes_supported": scopes_supported,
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
        let existing = match proxy_repo::list_dynamic_clients(conn.conn(), &proxy_id) {
            Ok(list) => list,
            Err(err) => {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("failed to check dynamic OAuth client quota: {err}"),
                );
            }
        };
        if existing.len() >= MAX_DCR_PER_WORKSPACE {
            let pruned = match proxy_repo::prune_dynamic_clients(
                conn.conn(),
                &proxy_id,
                now,
                DCR_IDLE_PRUNE_MS,
                DCR_PRUNE_BATCH,
            ) {
                Ok(count) => count,
                Err(err) => {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &format!("failed to prune dynamic OAuth clients: {err}"),
                    );
                }
            };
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
    let proxy_title = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        match proxy_repo::get_proxy(conn.conn(), &proxy_id) {
            Ok(Some(p)) => format!("Proxy: {}", p.title),
            Ok(None) => proxy_id.clone(),
            Err(e) => {
                record_oauth_db_error(
                    &state,
                    "failed to load proxy title for OAuth consent",
                    "proxy_id",
                    &proxy_id,
                    e,
                );
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server Error",
                    "Unable to load proxy metadata.",
                );
            }
        }
    };
    let base = crate::proxy_hub::proxy_resource_base(&state, &proxy_id);
    let resource = match q.resource.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match validate_proxy_resource(raw, &base) {
            Ok(canon) => canon,
            Err(msg) => return html_error(StatusCode::BAD_REQUEST, "Invalid Resource", msg),
        },
        _ => base,
    };

    let now = now_ms();
    let remembered = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        match repo::find_remembered_consent(
            conn.conn(),
            "proxy",
            &proxy_id,
            client_id,
            redirect_uri,
            &resource,
        ) {
            Ok(v) => v,
            Err(e) => {
                record_oauth_db_error(
                    &state,
                    "failed to load remembered proxy OAuth consent",
                    "proxy_id",
                    &proxy_id,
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
    if let Some(rem) = remembered {
        let code = accounts::new_token();
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if proxy_repo::store_auth_code(
            conn.conn(),
            &repo::NewAuthCode {
                raw_code: &code,
                workspace_id: &proxy_id,
                client_id,
                user_id: rem.user_id,
                redirect_uri,
                code_challenge,
                code_challenge_method: "S256",
                scopes: &[],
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
            "proxy.oauth.authorized_remembered",
            Some("proxy_instance"),
            Some(&proxy_id),
            None,
            &json!({
                "client_id": client_id,
                "single_session": rem.single_session,
                "remembered": true,
            })
            .to_string(),
            now,
        ) {
            state.control.logger.error(
                "Proxy OAuth remembered consent audit failed",
                &[
                    crate::logging::field("proxy_id", &proxy_id),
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

fn proxy_access_ttl_secs(rt: &ToolRuntime, proxy_id: &str) -> Result<i64, String> {
    let conn = mcp_studio_core::lock(&rt.db);
    let ttl = proxy_repo::get_oauth_config(conn.conn(), proxy_id)
        .map_err(|e| {
            rt.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load proxy OAuth config for token TTL: {e}")
        })?
        .and_then(|c| c.access_token_ttl_secs)
        .filter(|&s| s >= 60)
        .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS);
    Ok(ttl)
}

#[allow(clippy::too_many_arguments)] // maps directly to RFC 6749 proxy token issuance claims & DB columns
fn issue_proxy_token_pair(
    state: &Arc<AppState>,
    proxy_id: &str,
    issuer: &str,
    client_id: &str,
    user_id: i64,
    audience: &str,
    single_session: bool,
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
    let access_ttl_secs = match proxy_access_ttl_secs(&state.runtime, proxy_id) {
        Ok(ttl) => ttl,
        Err(e) => {
            state.control.logger.warn(
                "failed to load proxy OAuth config for token TTL",
                &[
                    crate::logging::field("proxy_id", proxy_id),
                    crate::logging::field("error", &e),
                ],
            );
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e);
        }
    };
    let refresh_ttl_ms = (access_ttl_secs.saturating_mul(1000)).max(DEFAULT_REFRESH_TOKEN_TTL_MS);
    let now_secs = now / 1000;
    let exp_secs = now_secs.saturating_add(access_ttl_secs);
    let jti = accounts::new_id();
    let aud_claim = if audience == issuer {
        json!(issuer)
    } else {
        json!([issuer, audience])
    };
    let issued_scopes = match proxy_supported_oauth_scopes(&state.runtime, proxy_id) {
        Ok(s) => s,
        Err(e) => {
            state.control.logger.warn(
                "failed to load proxy OAuth supported scopes for token issuance",
                &[
                    crate::logging::field("proxy_id", proxy_id),
                    crate::logging::field("error", &e),
                ],
            );
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e);
        }
    };
    let mut claims = json!({
        "iss": issuer,
        "sub": format!("user:{user_id}:{client_id}"),
        "aud": aud_claim,
        "client_id": client_id,
        "proxy_id": proxy_id,
        "single_session": single_session,
        "iat": now_secs,
        "exp": exp_secs,
        "jti": jti,
    });
    if !issued_scopes.is_empty()
        && let Some(obj) = claims.as_object_mut()
    {
        obj.insert("scope".to_string(), json!(issued_scopes.join(" ")));
    }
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
        single_session,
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
