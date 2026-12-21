use axum::body::Body;
use axum::http::{HeaderMap, Method, Request};
use http_body_util::BodyExt;
use mcp_studio_storage::accounts;
use mcp_studio_storage::db::Db;
use mcp_studio_storage::secrets::{KeySource, MasterKey};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const LOOPBACK: &str = "127.0.0.1";

fn setup_control_router() -> (axum::Router, String, String) {
    let (app, _state, cookie, csrf) = setup_control_router_with_state();
    (app, cookie, csrf)
}

fn setup_control_router_with_state() -> (axum::Router, crate::http::SharedState, String, String) {
    let mut nonce = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
    let db_path = std::env::temp_dir().join(format!(
        "mcp-studio-proxy-api-test-{}.db",
        hex::encode(nonce)
    ));
    let db = Db::open(&db_path).unwrap();
    let backups = std::env::temp_dir().join("mcp-studio-proxy-api-test-backups");
    let _ = std::fs::create_dir_all(&backups);
    mcp_studio_storage::db::migrate(&db, &db_path, &backups, 0).unwrap();

    let mk = MasterKey {
        key: [0x44u8; 32].into(),
        version: 1,
        source: KeySource::Env,
        path: None,
    };
    let pepper = mcp_studio_storage::auth::derive_pepper(&mk.key[..]);
    let rt = crate::tools::ToolRuntime::new_with_options(db, 5000, pepper, mk, vec![]);
    let cfg = crate::config::Config::default();
    let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    let state = crate::http::build_state(
        &cfg,
        &std::env::temp_dir().to_string_lossy(),
        rt,
        None,
        logger,
    );

    let now = crate::control::now_ms();
    let user_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        accounts::create_user(db.conn(), "admin", "Admin", "hash-placeholder", now)
            .unwrap()
            .id
    };
    let (raw_sess, csrf) = crate::control::create_session(&state, user_id, &HeaderMap::new(), now)
        .ok()
        .unwrap();
    let cookie = format!("{}={raw_sess}", crate::control::SESSION_COOKIE);
    let app = crate::control::router(state.clone());
    (app, state, cookie, csrf)
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: &str,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (axum::http::StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", format!("{LOOPBACK}:8787"))
        .header("cookie", cookie);
    if let Some(c) = csrf {
        builder = builder.header("x-csrf-token", c);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn proxy_hub_crud_secrets_redaction_and_auth_api() {
    let (app, cookie, csrf) = setup_control_router();

    // 1. CSRF required on POST /api/v1/proxies
    let (st, _) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        None,
        Some(json!({ "title": "Serena Proxy" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);

    // 2. Create proxy (progressive disclosure: title only)
    let (st, created) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        Some(&csrf),
        Some(json!({ "title": "Serena Local" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
    let pid = created["proxy"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["proxy"]["slug"].as_str(), Some("serena-local"));

    // 3. Patch target_url + AEAD secret header; verify secret value is never returned
    let target_url = format!("http://{LOOPBACK}:9123/mcp");
    let (st, patched) = send(
        &app,
        Method::PATCH,
        &format!("/api/v1/proxies/{pid}"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "target_url": target_url,
            "forwarded_headers": { "X-Client": "mcp-studio" },
            "set_secret_headers": { "X-Upstream-Key": "top-secret-999" }
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {patched}");
    let dumped = patched.to_string();
    assert!(
        !dumped.contains("top-secret-999"),
        "secret leaked in API response"
    );
    assert_eq!(
        patched["proxy"]["secret_headers"][0].as_str(),
        Some("X-Upstream-Key")
    );

    // 4. Enable bearer auth -> auto-generates default token, plus manual create, rotate & revoke
    let (st, bearer_auth) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mode": "bearer", "applies_to": "all" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {bearer_auth}");
    let auto_plain = bearer_auth["default_token"]["plaintext"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(auto_plain.starts_with("mcs_"));
    let auto_tid = bearer_auth["default_token"]["token"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, rot_resp) = send(
        &app,
        Method::POST,
        &format!("/api/v1/proxies/{pid}/tokens/{auto_tid}/rotate"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {rot_resp}");
    let rotated_plain = rot_resp["plaintext"].as_str().unwrap().to_string();
    assert!(rotated_plain.starts_with("mcs_"));
    assert_ne!(rotated_plain, auto_plain);
    let rotated_tid = rot_resp["token"]["id"].as_str().unwrap().to_string();

    let (st, _) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/proxies/{pid}/tokens/{rotated_tid}"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK);

    // 5. OAuth requires a dedicated hostname on this proxy; duplicate hostname rejected
    let (st_no_host, _) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mode": "oauth", "applies_to": "public_only" })),
    )
    .await;
    assert_eq!(st_no_host, axum::http::StatusCode::UNPROCESSABLE_ENTITY);

    let dedicated_host = ["serena", "local", "test"].join(".");
    let (st, cf_tun_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/tunnel"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "provider": "cloudflare",
            "hostname": dedicated_host,
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {cf_tun_resp}");
    assert!(
        cf_tun_resp["verify"].is_null(),
        "auto-verify must be held back before Cloudflare Remote sync completes: {cf_tun_resp}"
    );

    let (st, ext_tun_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/tunnel"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "provider": "external",
            "hostname": dedicated_host,
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {ext_tun_resp}");
    assert_eq!(
        ext_tun_resp["verify"]["dns_status"].as_str(),
        Some("pending")
    );

    // Second proxy cannot share the same dedicated hostname
    let (st, created2) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        Some(&csrf),
        Some(json!({ "title": "Other Proxy" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::CREATED);
    let pid2 = created2["proxy"]["id"].as_str().unwrap().to_string();
    let (st_dup, _) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid2}/tunnel"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "provider": "external",
            "hostname": dedicated_host,
        })),
    )
    .await;
    assert_eq!(st_dup, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    let _ = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/proxies/{pid2}"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;

    // Multi-Auth: passthrough locally + oauth on public tunnel (no MCP scopes)
    let (st, auth_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "methods": [
                { "method": "passthrough", "applies_to": "local_only", "enabled": true },
                { "method": "oauth", "applies_to": "public_only", "enabled": true }
            ]
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {auth_resp}");
    assert_eq!(auth_resp["allows_public_tunnel"].as_bool(), Some(true));
    assert_eq!(auth_resp["has_dedicated_hostname"].as_bool(), Some(true));

    let issuer = format!("https://{dedicated_host}");
    let (st, oauth_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/oauth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "issuer": issuer })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK, "body: {oauth_resp}");
    assert_eq!(oauth_resp["oauth"]["scopes"], json!([]));

    // 6. List proxies & delete proxy
    let (st, list_resp) = send(&app, Method::GET, "/api/v1/proxies", &cookie, None, None).await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(list_resp["proxies"].as_array().unwrap().len(), 1);

    // Verify GET /api/v1/proxies/{id}/client-config returns local + public endpoints without leaking secrets
    let (st_tok, new_tok_resp) = send(
        &app,
        Method::POST,
        &format!("/api/v1/proxies/{pid}/tokens"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_tok, axum::http::StatusCode::CREATED);
    let secret_plain = new_tok_resp["plaintext"].as_str().unwrap().to_string();
    assert!(secret_plain.starts_with("mcs_"));

    let (st_cfg, cfg_resp) = send(
        &app,
        Method::GET,
        &format!("/api/v1/proxies/{pid}/client-config"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st_cfg, axum::http::StatusCode::OK, "body: {cfg_resp}");
    let cfg_dump = cfg_resp.to_string();
    assert!(
        !cfg_dump.contains(&secret_plain),
        "stored proxy token must never leak in /client-config"
    );
    assert!(
        !cfg_dump.contains("top-secret-999"),
        "AEAD secret header must never leak in /client-config"
    );
    assert_eq!(cfg_resp["data"]["target_type"], "proxy");
    assert_eq!(
        cfg_resp["data"]["public"]["streamable_url"],
        format!("https://{dedicated_host}/mcp")
    );
    assert_eq!(
        cfg_resp["data"]["auth"]["oauth"]["issuer"],
        format!("https://{dedicated_host}")
    );
    assert_eq!(
        cfg_resp["data"]["auth"]["token_placeholder"],
        "<PASTE_YOUR_MCS_TOKEN>"
    );

    let (st, del_resp) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/proxies/{pid}"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(del_resp["deleted"].as_bool(), Some(true));
}

#[tokio::test]
async fn as_d1_api_mcp_mode_public_edge_auth_guard_and_scoped_tokens() {
    let (app, cookie, csrf) = setup_control_router();

    // 1. Create defaults to transparent
    let (st, created) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        Some(&csrf),
        Some(json!({ "title": "Coordinated API Proxy" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
    assert_eq!(created["proxy"]["mcp_mode"].as_str(), Some("transparent"));
    let pid = created["proxy"]["id"].as_str().unwrap().to_string();

    // 2. Configure external public tunnel while auth is still passthrough + confirm=true
    let (st_tun, tun_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/tunnel"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "provider": "external",
            "hostname": "coord-guard.example.test",
            "confirm_target_handles_auth": true
        })),
    )
    .await;
    assert_eq!(st_tun, axum::http::StatusCode::OK, "body: {tun_resp}");

    // 3. Switching to coordinated while publicly exposed with passthrough MUST fail with 422
    let (st_deny, deny_resp) = send(
        &app,
        Method::PATCH,
        &format!("/api/v1/proxies/{pid}"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mcp_mode": "coordinated" })),
    )
    .await;
    assert_eq!(
        st_deny,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "body: {deny_resp}"
    );
    assert_eq!(deny_resp["error"]["code"].as_str(), Some("invalid_config"));

    // 4. Enable Edge Bearer auth (disabling public passthrough), then switch to coordinated succeeds!
    let (st_auth, _) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mode": "bearer", "applies_to": "all" })),
    )
    .await;
    assert_eq!(st_auth, axum::http::StatusCode::OK);

    let (st_ok, ok_resp) = send(
        &app,
        Method::PATCH,
        &format!("/api/v1/proxies/{pid}"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mcp_mode": "coordinated" })),
    )
    .await;
    assert_eq!(st_ok, axum::http::StatusCode::OK, "body: {ok_resp}");
    assert_eq!(ok_resp["proxy"]["mcp_mode"].as_str(), Some("coordinated"));
    assert_eq!(
        ok_resp["proxy"]["allows_public_tunnel"].as_bool(),
        Some(true)
    );

    // 5. Attempting to re-enable public passthrough while coordinated + public tunnel is rejected!
    let (st_re_pass, re_pass_resp) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mode": "passthrough", "applies_to": "all" })),
    )
    .await;
    assert_eq!(
        st_re_pass,
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "body: {re_pass_resp}"
    );

    // 6. Create scoped proxy token with gh:write
    let (st_tok, tok_resp) = send(
        &app,
        Method::POST,
        &format!("/api/v1/proxies/{pid}/tokens"),
        &cookie,
        Some(&csrf),
        Some(json!({ "expires_in_days": 30, "scopes": ["gh:write"] })),
    )
    .await;
    assert_eq!(st_tok, axum::http::StatusCode::CREATED, "body: {tok_resp}");
    assert_eq!(tok_resp["token"]["scopes"], json!(["gh:write"]));
}

#[tokio::test]
async fn aud_a2_02_proxy_hub_endpoints_propagate_db_errors() {
    let (app, state, cookie, csrf) = setup_control_router_with_state();
    let (st, created) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        Some(&csrf),
        Some(json!({ "title": "Err Prop Proxy" })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::CREATED, "body: {created}");
    let pid = created["proxy"]["id"].as_str().unwrap().to_string();

    // 1. Drop proxy_api_tokens -> auth GET, client-config, and bearer auth PUT return 500 db_error.
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE proxy_api_tokens", [])
            .unwrap();
    }
    let (st_auth, body_auth) = send(
        &app,
        Method::GET,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st_auth, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_auth["error"]["code"], "db_error");

    let (st_cfg, body_cfg) = send(
        &app,
        Method::GET,
        &format!("/api/v1/proxies/{pid}/client-config"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st_cfg, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_cfg["error"]["code"], "db_error");

    let (st_put, body_put) = send(
        &app,
        Method::PUT,
        &format!("/api/v1/proxies/{pid}/auth"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mode": "bearer", "applies_to": "all" })),
    )
    .await;
    assert_eq!(st_put, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_put["error"]["code"], "db_error");

    // 2. Drop proxy_auth_methods -> proxy view GET, auth GET, client-config, and coordinated PATCH return 500 db_error.
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE proxy_auth_methods", [])
            .unwrap();
    }
    for uri in [
        format!("/api/v1/proxies/{pid}"),
        format!("/api/v1/proxies/{pid}/auth"),
        format!("/api/v1/proxies/{pid}/client-config"),
    ] {
        let (st_err, body_err) = send(&app, Method::GET, &uri, &cookie, None, None).await;
        assert_eq!(
            st_err,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "uri: {uri}"
        );
        assert_eq!(body_err["error"]["code"], "db_error", "uri: {uri}");
    }
    let (st_patch, body_patch) = send(
        &app,
        Method::PATCH,
        &format!("/api/v1/proxies/{pid}"),
        &cookie,
        Some(&csrf),
        Some(json!({ "mcp_mode": "coordinated", "host": "0.0.0.0" })),
    )
    .await;
    assert_eq!(st_patch, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_patch["error"]["code"], "db_error");
}

#[tokio::test]
async fn t_sh_12_proxy_tunnel_get_fails_closed_on_policy_db_error() {
    use std::sync::atomic::Ordering;

    let (app, state, cookie, csrf) = setup_control_router_with_state();
    let (st, created) = send(
        &app,
        Method::POST,
        "/api/v1/proxies",
        &cookie,
        Some(&csrf),
        Some(json!({
            "title": "TSH12 Tunnel Get",
            "target_url": "https://example.com/mcp",
            "transport": "streamable",
            "host": "127.0.0.1"
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::CREATED);
    let pid = created["proxy"]["id"].as_str().unwrap().to_string();

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE proxy_auth_methods", [])
            .unwrap();
    }
    let (st_err, body_err) = send(
        &app,
        Method::GET,
        &format!("/api/v1/proxies/{pid}/tunnel"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st_err, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_err["error"]["code"], "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );
}
