use super::*;
use crate::control::ApiJson;
use crate::http::resource_base;
use axum::extract::Path;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use http_body_util::BodyExt;
use std::sync::Arc;

fn std_base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        &dir.to_string_lossy(),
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
    let expected_res = format!("{}/mcp", resource_base(state, ws).unwrap());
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
            single_session: false,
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
    assert!(validate_target_resource(&format!("{}://127.0.0.1/mcp", "https"), &expected).is_err());
    assert!(validate_target_resource(&format!("{}://localhost/mcp", "ftp"), &expected).is_err());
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
    let base_mcp = format!("{}/mcp", resource_base(&state, &ws).unwrap());

    for bad_res in [
        String::new(),
        format!("{base_mcp}#frag"),
        format!("{base_mcp}?x=1"),
        format!("{}/other", resource_base(&state, &ws).unwrap()),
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
        &dir.to_string_lossy(),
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
            single_session: false,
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
                        single_session: false,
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
                        single_session: false,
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

fn operator_session_headers(state: &SharedState, user_id: i64) -> HeaderMap {
    let now = now_ms();
    let raw_tok = accounts::new_token();
    let raw_csrf = accounts::new_token();
    let tok_hash = accounts::token_hash(&raw_tok);
    let csrf_hash = accounts::token_hash(&raw_csrf);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::insert_session(
            conn.conn(),
            &accounts::NewSession {
                token_hash: &tok_hash,
                csrf_hash: &csrf_hash,
                user_id,
                now,
                expires_at: now + 3_600_000,
                ip: Some("127.0.0.1"),
                user_agent: Some("oauth-test"),
            },
        )
        .unwrap();
    }
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::COOKIE,
        format!("mcp_studio_session={raw_tok}").parse().unwrap(),
    );
    h.insert("x-csrf-token", raw_csrf.parse().unwrap());
    h
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, q) = url.split_once('?')?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn decode_jwt_claims(token: &str) -> Value {
    let payload_b64 = token.split('.').nth(1).expect("jwt payload segment");
    let bytes = base64url_or_std_decode(payload_b64).expect("base64url decode jwt");
    serde_json::from_slice(&bytes).expect("json jwt claims")
}

#[tokio::test]
async fn f28_consent_single_session_remember_and_pkce_workspace() {
    let (state, ws, uid, _px) = oauth_state_with_config(crate::config::Config::default());
    *mcp_studio_core::lock(&state.control.dashboard_origin) =
        Some(format!("{}://127.0.0.1:8787", "http"));
    let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");
    let expected_res = format!("{}/mcp", resource_base(&state, &ws).unwrap());
    let cid = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: &ws,
                client_name: "F28 Workspace Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &["tools:read".to_string(), "tickets:read".to_string()],
                now: now_ms(),
            },
        )
        .unwrap()
        .client_id
    };
    let sess_headers = operator_session_headers(&state, uid);

    // 1. Deny with single_session + remember must NOT persist remembered consent.
    let v_deny = "pkce-verifier-deny-0123456789abcdefghijklmnopqrstuvwxyz";
    let resp_deny_auth = authorize_get(
        State(state.clone()),
        ws.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            scope: Some("tools:read".into()),
            state: Some("st-deny".into()),
            code_challenge: Some(pkce_s256(v_deny)),
            code_challenge_method: Some("S256".into()),
            resource: Some(expected_res.clone()),
        }),
    )
    .await;
    assert_eq!(resp_deny_auth.status(), StatusCode::SEE_OTHER);
    let loc_deny = resp_deny_auth
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let consent_id_deny = extract_query_param(&loc_deny, "consent").expect("consent id");
    let deny_res = decide_consent(
        State(state.clone()),
        Path(consent_id_deny),
        sess_headers.clone(),
        ApiJson(ConsentDecision {
            action: ConsentAction::Deny,
            single_session: true,
            remember: true,
        }),
    )
    .await
    .ok()
    .expect("decide_consent deny ok");
    let deny_redir = deny_res.0["data"]["redirect_uri"].as_str().unwrap();
    assert_eq!(
        extract_query_param(deny_redir, "error").as_deref(),
        Some("access_denied")
    );
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            repo::find_remembered_consent(
                conn.conn(),
                "workspace",
                &ws,
                &cid,
                &cb_uri,
                &expected_res,
            )
            .unwrap()
            .is_none()
        );
    }

    // 2. Allow with single_session=true & remember=true persists flag & remembered consent.
    let v1 = "pkce-verifier-allow1-0123456789abcdefghijklmnopqrstuvwxyz";
    let resp_auth1 = authorize_get(
        State(state.clone()),
        ws.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            scope: Some("tools:read".into()),
            state: Some("st-allow1".into()),
            code_challenge: Some(pkce_s256(v1)),
            code_challenge_method: Some("S256".into()),
            resource: Some(expected_res.clone()),
        }),
    )
    .await;
    assert_eq!(resp_auth1.status(), StatusCode::SEE_OTHER);
    let loc1 = resp_auth1
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let consent_id1 = extract_query_param(&loc1, "consent").expect("consent id");
    let allow_res = decide_consent(
        State(state.clone()),
        Path(consent_id1),
        sess_headers.clone(),
        ApiJson(ConsentDecision {
            action: ConsentAction::Allow,
            single_session: true,
            remember: true,
        }),
    )
    .await
    .ok()
    .expect("decide_consent allow ok");
    let cb1 = allow_res.0["data"]["redirect_uri"].as_str().unwrap();
    let code1 = extract_query_param(cb1, "code").expect("auth code");

    // Verify remembered consent row persisted in SQLite.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rem = repo::find_remembered_consent(
            conn.conn(),
            "workspace",
            &ws,
            &cid,
            &cb_uri,
            &expected_res,
        )
        .unwrap()
        .expect("remembered consent saved");
        assert!(rem.single_session);
        assert_eq!(rem.scopes, vec!["tools:read".to_string()]);
    }

    // Exchange code1 -> JWT has single_session=true, refresh token has single_session=true.
    let tok1_resp = token_endpoint(
            State(state.clone()),
            ws.clone(),
            HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code1}&code_verifier={v1}&client_id={cid}&redirect_uri={}",
                percent_encode(&cb_uri)
            )),
        )
        .await;
    let (st1, _, j1) = resp_json(tok1_resp).await;
    assert_eq!(st1, StatusCode::OK);
    let claims1 = decode_jwt_claims(j1["access_token"].as_str().unwrap());
    assert_eq!(claims1["single_session"], Value::Bool(true));
    let rt1 = j1["refresh_token"].as_str().unwrap().to_string();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rts = repo::list_refresh_tokens(conn.conn(), &ws).unwrap();
        assert_eq!(rts.len(), 1);
        assert!(rts[0].single_session);
    }

    // Refresh rotation preserves single_session=true in JWT & rotated refresh token.
    let rot_resp = token_endpoint(
        State(state.clone()),
        ws.clone(),
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=refresh_token&refresh_token={rt1}&client_id={cid}"
        )),
    )
    .await;
    let (st_rot, _, j_rot) = resp_json(rot_resp).await;
    assert_eq!(st_rot, StatusCode::OK);
    let claims_rot = decode_jwt_claims(j_rot["access_token"].as_str().unwrap());
    assert_eq!(claims_rot["single_session"], Value::Bool(true));
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rts = repo::list_refresh_tokens(conn.conn(), &ws).unwrap();
        assert_eq!(rts.len(), 1);
        assert!(rts[0].single_session);
    }

    // 3. Subsequent authorize_get with remembered consent & NEW PKCE S256 bypasses consent screen.
    let v2 = "pkce-verifier-remembered2-0123456789abcdefghijklmnopqr";
    let resp_rem = authorize_get(
        State(state.clone()),
        ws.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            scope: Some("tools:read".into()),
            state: Some("st-rem".into()),
            code_challenge: Some(pkce_s256(v2)),
            code_challenge_method: Some("S256".into()),
            resource: Some(expected_res.clone()),
        }),
    )
    .await;
    assert_eq!(resp_rem.status(), StatusCode::SEE_OTHER);
    let loc_rem = resp_rem
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        loc_rem.starts_with(&cb_uri),
        "expected direct callback redirect, got {loc_rem}"
    );
    assert_eq!(
        extract_query_param(&loc_rem, "state").as_deref(),
        Some("st-rem")
    );
    let code2 = extract_query_param(&loc_rem, "code").expect("remembered auth code");

    // Old verifier v1 MUST fail PKCE S256 on code2 without burning it.
    let bad_pkce = token_endpoint(
        State(state.clone()),
        ws.clone(),
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code2}&code_verifier={v1}&client_id={cid}"
        )),
    )
    .await;
    let (st_bad, _, j_bad) = resp_json(bad_pkce).await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    assert_eq!(j_bad["error"], "invalid_grant");

    // Correct new verifier v2 succeeds and preserves single_session=true.
    let ok_pkce = token_endpoint(
        State(state.clone()),
        ws.clone(),
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code2}&code_verifier={v2}&client_id={cid}"
        )),
    )
    .await;
    let (st_ok, _, j_ok) = resp_json(ok_pkce).await;
    assert_eq!(st_ok, StatusCode::OK);
    let claims2 = decode_jwt_claims(j_ok["access_token"].as_str().unwrap());
    assert_eq!(claims2["single_session"], Value::Bool(true));

    // 4. Escalated scope is NOT bypassed and requires consent screen again.
    let resp_esc = authorize_get(
        State(state.clone()),
        ws.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            scope: Some("tools:read tickets:read".into()),
            state: Some("st-esc".into()),
            code_challenge: Some(pkce_s256(v2)),
            code_challenge_method: Some("S256".into()),
            resource: Some(expected_res.clone()),
        }),
    )
    .await;
    assert_eq!(resp_esc.status(), StatusCode::SEE_OTHER);
    let loc_esc = resp_esc
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc_esc.contains("?consent="),
        "expected consent screen on scope escalation, got {loc_esc}"
    );

    // 5. Revoking remembered consent restores consent prompt for tools:read.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert_eq!(
            repo::revoke_remembered_consent(conn.conn(), "workspace", &ws, &cid, now_ms()).unwrap(),
            1
        );
    }
    let resp_after_rev = authorize_get(
        State(state.clone()),
        ws.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(cid),
            redirect_uri: Some(cb_uri),
            scope: Some("tools:read".into()),
            state: Some("st-after".into()),
            code_challenge: Some(pkce_s256(v2)),
            code_challenge_method: Some("S256".into()),
            resource: Some(expected_res),
        }),
    )
    .await;
    assert_eq!(resp_after_rev.status(), StatusCode::SEE_OTHER);
    let loc_after = resp_after_rev
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc_after.contains("?consent="));
}

#[tokio::test]
async fn f28_consent_single_session_remember_and_pkce_proxy() {
    let (state, _ws, uid, px) = oauth_state_with_config(crate::config::Config::default());
    *mcp_studio_core::lock(&state.control.dashboard_origin) =
        Some(format!("{}://127.0.0.1:8787", "http"));
    let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");
    let base = crate::proxy_hub::proxy_resource_base(&state, &px);
    let pcid = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        proxy_repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: &px,
                client_name: "F28 Proxy Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now: now_ms(),
            },
        )
        .unwrap()
        .client_id
    };
    let sess_headers = operator_session_headers(&state, uid);

    let v1 = "pkce-proxy-verifier1-0123456789abcdefghijklmnopqrstuvwxyz";
    let resp1 = proxy_authorize_get(
        State(state.clone()),
        px.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(pcid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            state: Some("px-1".into()),
            code_challenge: Some(pkce_s256(v1)),
            code_challenge_method: Some("S256".into()),
            resource: Some(base.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(resp1.status(), StatusCode::SEE_OTHER);
    let loc1 = resp1.headers().get("location").unwrap().to_str().unwrap();
    let consent_id = extract_query_param(loc1, "consent").expect("proxy consent id");

    let allow = decide_consent(
        State(state.clone()),
        Path(consent_id),
        sess_headers,
        ApiJson(ConsentDecision {
            action: ConsentAction::Allow,
            single_session: true,
            remember: true,
        }),
    )
    .await
    .ok()
    .expect("decide_consent proxy allow ok");
    let cb1 = allow.0["data"]["redirect_uri"].as_str().unwrap();
    let code1 = extract_query_param(cb1, "code").expect("proxy code");

    let tok1 = proxy_token_endpoint(
        State(state.clone()),
        px.clone(),
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code1}&code_verifier={v1}&client_id={pcid}"
        )),
    )
    .await;
    let (st1, _, j1) = resp_json(tok1).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        decode_jwt_claims(j1["access_token"].as_str().unwrap())["single_session"],
        Value::Bool(true)
    );
    let rt1 = j1["refresh_token"].as_str().unwrap();

    // Refresh rotation preserves single_session=true.
    let tok_rot = proxy_token_endpoint(
        State(state.clone()),
        px.clone(),
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=refresh_token&refresh_token={rt1}&client_id={pcid}"
        )),
    )
    .await;
    let (st_rot, _, j_rot) = resp_json(tok_rot).await;
    assert_eq!(st_rot, StatusCode::OK);
    assert_eq!(
        decode_jwt_claims(j_rot["access_token"].as_str().unwrap())["single_session"],
        Value::Bool(true)
    );

    // Remembered proxy authorize bypasses consent screen and enforces new PKCE S256 verifier.
    let v2 = "pkce-proxy-verifier2-0123456789abcdefghijklmnopqrstuvwxyz";
    let resp2 = proxy_authorize_get(
        State(state.clone()),
        px.clone(),
        Query(AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: Some(pcid.clone()),
            redirect_uri: Some(cb_uri.clone()),
            state: Some("px-2".into()),
            code_challenge: Some(pkce_s256(v2)),
            code_challenge_method: Some("S256".into()),
            resource: Some(base),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(resp2.status(), StatusCode::SEE_OTHER);
    let loc2 = resp2.headers().get("location").unwrap().to_str().unwrap();
    assert!(
        loc2.starts_with(&cb_uri),
        "expected direct proxy callback, got {loc2}"
    );
    let code2 = extract_query_param(loc2, "code").expect("remembered proxy code");

    let tok2 = proxy_token_endpoint(
        State(state),
        px,
        HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code2}&code_verifier={v2}&client_id={pcid}"
        )),
    )
    .await;
    let (st2, _, j2) = resp_json(tok2).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        decode_jwt_claims(j2["access_token"].as_str().unwrap())["single_session"],
        Value::Bool(true)
    );
}

#[test]
fn f28_consent_ui_has_single_session_and_remember_without_scope_checkboxes() {
    let html = include_str!("../assets/index.html");
    let start = html
        .find(r#"id="view-consent""#)
        .expect("view-consent section");
    let end = html[start..].find("</section>").expect("closing section") + start;
    let consent_html = &html[start..end];
    assert!(consent_html.contains(r#"id="consent-single-session""#));
    assert!(consent_html.contains(r#"id="consent-remember""#));
    assert!(!consent_html.contains(r#"name="scope""#));
    assert!(!consent_html.contains(r#"name="scopes""#));
    assert!(!consent_html.contains("onclick="));
    assert!(!consent_html.contains("onchange="));

    let core_js = include_str!("../assets/js/core.js");
    assert!(core_js.contains("consent-single-session"));
    assert!(core_js.contains("consent-remember"));
    assert!(core_js.contains("single_session"));
}

#[tokio::test]
async fn aud_a2_02_dcr_fails_closed_when_quota_or_prune_query_fails() {
    let (state, ws, _uid, px) = oauth_state_with_config(crate::config::Config::default());
    let now = now_ms();
    let old_ts = now - DCR_IDLE_PRUNE_MS - 10_000;
    let cb = format!("{}://127.0.0.1:4321/cb", "http");
    let payload =
        Bytes::from(json!({ "client_name": "QuotaFail", "redirect_uris": [cb] }).to_string());

    // Fill both workspace and proxy to MAX_DCR_PER_WORKSPACE, then block DELETE via SQLite triggers
    // so prune_dynamic_clients fails loudly with 500 server_error.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        for i in 0..MAX_DCR_PER_WORKSPACE {
            repo::create_dynamic_client(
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
            proxy_repo::create_dynamic_client(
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
        }
        conn.conn()
            .execute_batch(
                "CREATE TRIGGER fail_ws_dcr_del BEFORE DELETE ON oauth_dynamic_clients
                 BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END;
                 CREATE TRIGGER fail_px_dcr_del BEFORE DELETE ON proxy_oauth_dynamic_clients
                 BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END;",
            )
            .unwrap();
    }

    let ws_prune_err = register_client(State(state.clone()), ws.clone(), payload.clone()).await;
    let (ws_st, _, ws_j) = resp_json(ws_prune_err).await;
    assert_eq!(ws_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ws_j["error"], "server_error");

    let px_prune_err =
        proxy_register_client(State(state.clone()), px.clone(), payload.clone()).await;
    let (px_st, _, px_j) = resp_json(px_prune_err).await;
    assert_eq!(px_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(px_j["error"], "server_error");

    // Drop tables so list_dynamic_clients fails loudly with 500 server_error.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute_batch(
                "DROP TABLE oauth_dynamic_clients; DROP TABLE proxy_oauth_dynamic_clients;",
            )
            .unwrap();
    }

    let ws_list_err = register_client(State(state.clone()), ws, payload.clone()).await;
    let (ws_st, _, ws_j) = resp_json(ws_list_err).await;
    assert_eq!(ws_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ws_j["error"], "server_error");

    let px_list_err = proxy_register_client(State(state), px, payload).await;
    let (px_st, _, px_j) = resp_json(px_list_err).await;
    assert_eq!(px_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(px_j["error"], "server_error");
}

#[tokio::test]
async fn t_sh_2_oauth_provider_lookups_fail_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    // 1. Workspace OAuth: missing `workspace_oauth_config` & `oauth_dynamic_clients`
    //    must fail closed with 500 server_error and increment `persist_errors`.
    let (state, ws, user_id) = oauth_test_state();
    let (_client_id, _code, _verifier) = register_dcr_and_code(&state, &ws, user_id, "none", None);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute_batch("DROP TABLE workspace_oauth_config; DROP TABLE oauth_dynamic_clients;")
            .unwrap();
    }
    assert!(metadata::supported_scopes(&state, &ws).is_err());
    assert!(state.runtime.metrics.persist_errors.load(Ordering::Relaxed) >= 1);

    // 2. Proxy OAuth: missing `proxy_oauth_config` & `proxy_oauth_dynamic_clients`
    //    must fail closed on `proxy_supported_oauth_scopes` and `proxy_protected_resource_metadata`.
    let (state_px, _ws_px, _uid_px, px_id) =
        oauth_state_with_config(crate::config::Config::default());
    let base = crate::proxy_hub::proxy_resource_base(&state_px, &px_id);
    assert!(
        crate::proxy_hub::proxy_protected_resource_metadata(&state_px, &px_id, &base, None)
            .unwrap()
            .is_some()
    );
    {
        let conn = mcp_studio_core::lock(&state_px.runtime.db);
        conn.conn()
            .execute(
                "UPDATE proxy_instances SET mcp_mode = 'coordinated' WHERE id = ?1",
                rusqlite::params![&px_id],
            )
            .unwrap();
        conn.conn()
            .execute_batch("DROP TABLE proxy_oauth_config; DROP TABLE proxy_oauth_dynamic_clients;")
            .unwrap();
    }
    assert!(proxy::proxy_supported_oauth_scopes(&state_px.runtime, &px_id).is_err());
    assert!(
        crate::proxy_hub::proxy_protected_resource_metadata(&state_px, &px_id, &base, None)
            .is_err()
    );
}
