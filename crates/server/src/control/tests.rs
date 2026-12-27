use super::*;
use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use mcp_studio_storage::auth as token_repo;
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8787";

fn test_state(setup_token: Option<&str>) -> SharedState {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-control-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
    mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
        .unwrap();
    mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
    let runtime = crate::tools::ToolRuntime::new(db, 60_000);
    let cfg = crate::config::Config::default();
    crate::http::build_state(
        &cfg,
        &dir.to_string_lossy(),
        runtime,
        setup_token,
        Arc::new(Logger::new(crate::config::Level::Error)),
    )
}

fn req(
    method: Method,
    path: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", format!("{SESSION_COOKIE}={c}"));
    }
    if let Some(t) = csrf {
        b = b.header("x-csrf-token", t);
    }
    let body = match body {
        Some(v) => Body::from(v.to_string()),
        None => Body::empty(),
    };
    with_peer(b.body(body).unwrap(), [127, 0, 0, 1])
}

/// Inject the peer address (ConnectInfo) the way `axum::serve` does.
fn with_peer(mut r: Request<Body>, ip: [u8; 4]) -> Request<Body> {
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
    r
}

fn has_session_cookie(res: &Response) -> bool {
    res.headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with(&format!("{SESSION_COOKIE}=")))
}

fn session_cookie(res: &Response) -> Option<String> {
    let raw = res.headers().get(header::SET_COOKIE)?.to_str().ok()?;
    let v = raw.strip_prefix(&format!("{SESSION_COOKIE}="))?;
    Some(v.split(';').next()?.to_string())
}

async fn json_body(res: Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn cookie_and_json(res: Response) -> (Option<String>, Value) {
    let cookie = session_cookie(&res);
    (cookie, json_body(res).await)
}

#[tokio::test]
async fn setup_login_csrf_end_to_end() {
    let setup_token = "test-token-123";
    let app = router(test_state(Some(setup_token)));

    // public healthz
    let res = app
        .clone()
        .oneshot(req(Method::GET, "/healthz", None, None, None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Foreign host rejected (anti DNS rebinding)
    let bad = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("host", "evil.example")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(bad).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // setup_required = true
    let res = app
        .clone()
        .oneshot(req(Method::GET, "/api/v1/setup/status", None, None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert!(j["data"]["setup_required"].as_bool().unwrap());
    assert!(!j["data"]["setup_closed"].as_bool().unwrap());

    // protected route before setup → 403 setup_required
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/settings",
            None,
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // setup without token → 403
    let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/setup",
                None,
                None,
                Some(json!({"username": "operator", "display_name": "Op", "password": "strong-password"})),
            ))
            .await
            .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // setup sukses
    let setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-setup-token", setup_token)
        .body(Body::from(
            json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                .to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(has_session_cookie(&res));
    let (cookie, j) = cookie_and_json(res).await;
    let cookie = cookie.unwrap();
    assert_eq!(j["data"]["user"]["username"], "operator");

    // me → rotate CSRF
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/me",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());

    // mutation without CSRF → 403 csrf_invalid
    let res = app
        .clone()
        .oneshot(req(
            Method::PATCH,
            "/api/v1/account",
            Some(&cookie),
            None,
            Some(json!({"display_name": "New Name"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // mutation with CSRF → 200
    let res = app
        .clone()
        .oneshot(req(
            Method::PATCH,
            "/api/v1/account",
            Some(&cookie),
            Some(&csrf),
            Some(json!({"display_name": "New Name"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["user"]["display_name"], "New Name");

    // setup permanently closed
    let res = app
        .clone()
        .oneshot(req(Method::GET, "/api/v1/setup/status", None, None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert!(j["data"]["setup_closed"].as_bool().unwrap());
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/setup",
            None,
            None,
            Some(
                json!({"username": "second", "display_name": "Two", "password": "strong-password"}),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // login correct / wrong
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({"username": "operator", "password": "strong-password"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({"username": "operator", "password": "wrong"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // system settings needs a session; with a session it returns the read-only instance
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/settings",
            None,
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/settings",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert!(j["data"]["instance"]["control_plane_port"].is_number());
}

#[tokio::test]
async fn session_and_logout_all() {
    let setup_token = "tok-2";
    let app = router(test_state(Some(setup_token)));

    let setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-setup-token", setup_token)
        .body(Body::from(
            json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                .to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
        .await
        .unwrap();
    let cookie = session_cookie(&res).unwrap();

    // session list marks the current session
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/sessions",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    let list = j["data"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0]["current"].as_bool().unwrap());

    // logout-all revokes sessions
    let res_me = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/me",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res_me).await;
    let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/logout-all",
            Some(&cookie),
            Some(&csrf),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    // session is no longer valid
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/me",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_rate_limit_and_retry_after() {
    let app = router(test_state(None));
    let mut last = StatusCode::OK;
    for _ in 0..6 {
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({"username": "x", "password": "y"})),
            ))
            .await
            .unwrap();
        last = res.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    // the next attempt is also 429 and includes Retry-After
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({"username": "x", "password": "y"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn setup_loopback_only() {
    let app = router(test_state(Some("tok")));
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-setup-token", "tok")
        .body(Body::from(
            json!({"username": "operator", "password": "strong-password"}).to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(r, [10, 0, 0, 5]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "setup_loopback_only");
}

#[tokio::test]
async fn setup_rate_limit_429() {
    let app = router(test_state(Some("tok")));
    let mut last = StatusCode::OK;
    for _ in 0..4 {
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", "wrong")
            .body(Body::from(
                json!({"username": "op", "password": "strong-password"}).to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [127, 0, 0, 1]))
            .await
            .unwrap();
        last = res.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn foreign_origin_rejected() {
    let app = router(test_state(None));
    let r = Request::builder()
        .method(Method::GET)
        .uri("/version")
        .header("host", HOST)
        .header("origin", "http://evil.example")
        .body(Body::empty())
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(r, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn host_alias_loopback_accepted() {
    let app = router(test_state(None));
    let r = Request::builder()
        .method(Method::GET)
        .uri("/version")
        .header("host", "localhost:8787")
        .body(Body::empty())
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(r, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn corrupt_json_uses_error_envelope() {
    let app = router(test_state(None));
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from("{bad json"))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(r, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "invalid_json");
}

// ---------------------------------------------------------- F4c

async fn setup_operator(app: &Router, setup_token: &str) -> (String, String) {
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-setup-token", setup_token)
        .body(Body::from(
            json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                .to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(r, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let (cookie, j) = cookie_and_json(res).await;
    (
        cookie.unwrap(),
        j["data"]["csrf_token"].as_str().unwrap().to_string(),
    )
}

fn ws_id() -> &'static str {
    mcp_studio_storage::tickets::DEFAULT_WORKSPACE
}

#[tokio::test]
async fn builtin_oauth_discovery_dashboard_consent_and_mcp_initialize() {
    let state = test_state(Some("consent-test"));
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            ws_id(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                preferred_port: Some(Some(9845)),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    let mcp = crate::http::mcp_router(state.max_body).with_state(state.clone());
    let dashboard = router(state);
    let (cookie, csrf) = setup_operator(&dashboard, "consent-test").await;
    let issuer = "http://127.0.0.1:9845";
    let resource = format!("{issuer}/mcp");
    for (route, body) in [
        ("auth", json!({"mode": "oauth"})),
        (
            "oauth",
            json!({"issuer": resource, "resource": issuer, "scopes": ["tools:read"]}),
        ),
    ] {
        let path = format!("/api/v1/workspaces/{}/{route}", ws_id());
        let r = dashboard
            .clone()
            .oneshot(req(
                Method::PUT,
                &path,
                Some(&cookie),
                Some(&csrf),
                Some(body),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    for (path, field, expected) in [
        (
            "/.well-known/oauth-protected-resource/mcp",
            "resource",
            json!(resource),
        ),
        (
            "/.well-known/oauth-protected-resource/mcp",
            "authorization_servers",
            json!([issuer]),
        ),
        (
            "/.well-known/oauth-authorization-server",
            "issuer",
            json!(issuer),
        ),
    ] {
        let r = mcp
            .clone()
            .oneshot(req(Method::GET, path, None, None, None))
            .await
            .unwrap();
        assert_eq!(json_body(r).await[field], expected);
    }
    let callback = "https://client.example/callback";
    let registration = req(
        Method::POST,
        "/oauth/register",
        None,
        None,
        Some(json!({"redirect_uris": [callback], "scope": "tools:read"})),
    );
    let client = json_body(mcp.clone().oneshot(registration).await.unwrap()).await;
    let id = client["client_id"].as_str().unwrap();
    // RFC 7636 Appendix B test vector
    let authorize = format!(
        "/oauth/authorize?response_type=code&client_id={id}&redirect_uri={callback}&state=original&scope=tools:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
    );
    for action in ["deny", "allow"] {
        let r = mcp
            .clone()
            .oneshot(req(Method::GET, &authorize, None, None, None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let handle = r.headers()["location"]
            .to_str()
            .unwrap()
            .strip_prefix("http://127.0.0.1:8787/?consent=")
            .unwrap();
        let path = format!("/api/v1/oauth/consent/{handle}");
        let details = |cookie| req(Method::GET, &path, cookie, None, None);
        assert_eq!(
            dashboard
                .clone()
                .oneshot(details(None))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let review = json_body(
            dashboard
                .clone()
                .oneshot(details(Some(&cookie)))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(review["data"]["client_id"], id);
        let decision = |csrf| {
            req(
                Method::POST,
                &path,
                Some(&cookie),
                csrf,
                Some(json!({"action": action})),
            )
        };
        assert_eq!(
            dashboard
                .clone()
                .oneshot(decision(None))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let r = dashboard
            .clone()
            .oneshot(decision(Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let result = json_body(r).await;
        let url = result["data"]["redirect_uri"].as_str().unwrap();
        assert_eq!(
            dashboard
                .clone()
                .oneshot(decision(Some(&csrf)))
                .await
                .unwrap()
                .status(),
            StatusCode::GONE
        );
        if action == "deny" {
            assert_eq!(
                url,
                format!("{callback}?error=access_denied&state=original")
            );
            continue;
        }
        let code = url
            .strip_prefix(&format!("{callback}?code="))
            .unwrap()
            .strip_suffix("&state=original")
            .unwrap();
        let token = Request::post("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("grant_type=authorization_code&client_id={id}&code={code}&redirect_uri={callback}&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))).unwrap();
        let r = mcp.clone().oneshot(token).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let pair = json_body(r).await;
        let mut init = req(
            Method::POST,
            "/mcp",
            None,
            None,
            Some(
                json!({"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":crate::mcp::PROTOCOL_VERSION}}),
            ),
        );
        init.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", pair["access_token"].as_str().unwrap())
                .parse()
                .unwrap(),
        );
        let r = mcp.clone().oneshot(init).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers().contains_key(crate::mcp::SESSION_HEADER));
    }
}

#[tokio::test]
async fn f4c_header_editor_validation_and_persist() {
    let app = router(test_state(Some("tok-f4c-h")));
    let (cookie, csrf) = setup_operator(&app, "tok-f4c-h").await;
    let url = format!("/api/v1/workspaces/{}/headers", ws_id());

    // forbidden header → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"response_headers": {"Host": "x"}})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // CR/LF → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"response_headers": {"X-A": "a\r\nb"}})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // auth header must not be required → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"require_headers": ["Authorization"]})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // mutation without CSRF rejected
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &url,
            Some(&cookie),
            None,
            Some(json!({"response_headers": {"X-A": "1"}})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // valid → 200
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "response_headers": {"X-Frame-Options": "DENY"},
                "require_headers": ["X-Api-Version"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // persist
    let res = app
        .clone()
        .oneshot(req(Method::GET, &url, Some(&cookie), None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["response_headers"]["X-Frame-Options"], "DENY");
    assert_eq!(j["data"]["require_headers"][0], "X-Api-Version");
}

#[tokio::test]
async fn f4c_tokens_create_list_rotate_revoke() {
    let app = router(test_state(Some("tok-f4c-t")));
    let (cookie, csrf) = setup_operator(&app, "tok-f4c-t").await;
    let url = format!("/api/v1/workspaces/{}/tokens", ws_id());

    // create
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"name": "ci", "scopes": ["tickets:read"], "expires_in_days": 30})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let (_, j) = cookie_and_json(res).await;
    let token_id = j["data"]["id"].as_str().unwrap().to_string();
    let plaintext = j["data"]["token"].as_str().unwrap().to_string();
    assert!(plaintext.starts_with("mcs_"));
    assert!(j["data"]["expires_at"].is_number());

    // list: prefix shown, plaintext not
    let res = app
        .clone()
        .oneshot(req(Method::GET, &url, Some(&cookie), None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    let list = j["data"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0]["token"].is_null());
    assert!(list[0]["prefix"].as_str().unwrap().starts_with("mcs_"));

    // unknown scope → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            &url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"scopes": ["admin"]})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // rotate
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            &format!("/api/v1/tokens/{token_id}/rotate"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert_ne!(j["data"]["token"].as_str().unwrap(), plaintext);
    let rotated_id = j["data"]["id"].as_str().unwrap().to_string();

    // revoke the rotated token
    let res = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/tokens/{rotated_id}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    // revoke the second → 404
    let res = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/tokens/{rotated_id}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn f4c_auth_mode_and_oauth_config() {
    let app = router(test_state(Some("tok-f4c-a")));
    let (cookie, csrf) = setup_operator(&app, "tok-f4c-a").await;
    let auth_url = format!("/api/v1/workspaces/{}/auth", ws_id());
    let oauth_url = format!("/api/v1/workspaces/{}/oauth", ws_id());

    // initial mode none
    let res = app
        .clone()
        .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["mode"], "none");

    // invalid mode → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &auth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"mode": "keren"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // choose oauth → 200
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &auth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"mode": "oauth"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // issuer is not http(s) → 422
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &oauth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({"issuer": "ftp://x"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // upsert config
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &oauth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "issuer": "https://idp.example",
                "audience": "mcp-studio",
                "scopes": ["tools:read", "tickets:write"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(req(Method::GET, &oauth_url, Some(&cookie), None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["issuer"], "https://idp.example");
    assert_eq!(j["data"]["pkce_required"], true);

    // auth GET merges mode + oauth
    let res = app
        .clone()
        .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
        .await
        .unwrap();
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["mode"], "oauth");
    assert_eq!(j["data"]["oauth"]["issuer"], "https://idp.example");

    // If the workspace already has a registered tunnel hostname, the issuer must use that hostname
    let tunnel_url = format!("/api/v1/workspaces/{}/tunnel", ws_id());
    let reg_host = "mcp-ws.example";
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &tunnel_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "provider": "cloudflare",
                "hostname": reg_host
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Other hostname rejected 422
    let wrong_issuer = format!("{}://{}/realms/mcp", "https", "other.example");
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &oauth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "issuer": wrong_issuer,
                "client_id": "mcp-dev-1234abcd",
                "audience": "mcp-studio",
                "scopes": ["tools:read"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Registered hostname + valid path → 200
    let valid_issuer = format!("{}://{}/realms/mcp", "https", reg_host);
    let res = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &oauth_url,
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "issuer": valid_issuer,
                "client_id": "mcp-dev-1234abcd",
                "audience": "mcp-studio",
                "scopes": ["tools:read", "tickets:write"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn f4c_diagnostics_and_snippets() {
    let app = router(test_state(Some("tok-f4c-d")));
    let (cookie, _csrf) = setup_operator(&app, "tok-f4c-d").await;

    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            &format!("/api/v1/workspaces/{}/diagnostics", ws_id()),
            Some(&cookie),
            None,
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    let checks = j["data"]["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "mcp_initialize" && c["status"] == "ok")
    );

    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{}/snippets", ws_id()),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert!(
        j["data"]["streamable"]["url"]
            .as_str()
            .unwrap()
            .ends_with("/mcp")
    );
}

#[tokio::test]
async fn f4c_workspace_missing_404() {
    let app = router(test_state(Some("tok-f4c-404")));
    let (cookie, _csrf) = setup_operator(&app, "tok-f4c-404").await;
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/workspaces/does-not-exist/tokens",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "workspace_not_found");
}

#[tokio::test]
async fn trusted_proxy_https_origin_and_secure_cookie() {
    let cfg = crate::config::Config {
        control_plane_trusted_proxy_cidrs: vec!["10.0.0.0/8".into()],
        ..Default::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-cp-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
    mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
        .unwrap();
    let runtime = crate::tools::ToolRuntime::new(db, 60_000);
    let state = crate::http::build_state(
        &cfg,
        &dir.to_string_lossy(),
        runtime,
        Some("tok-tls-1"),
        Arc::new(Logger::new(crate::config::Level::Error)),
    );
    let app = router(state);

    // Setup on plain loopback HTTP -> cookie does NOT include Secure.
    let setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-setup-token", "tok-tls-1")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-tls-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let raw_plain = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!raw_plain.contains("Secure"));

    // Spoofed X-Forwarded-Proto: https from untrusted peer (192.168.1.9) ->
    // https:// Origin rejected 403 and no Secure cookie issued.
    let spoof_origin = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/setup/status")
        .header("host", HOST)
        .header("origin", format!("https://{HOST}"))
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(spoof_origin, [192, 168, 1, 9]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Trusted proxy peer (10.1.2.3) with X-Forwarded-Proto: https ->
    // https:// Origin accepted, http:// downgraded Origin rejected, login sets `; Secure`.
    let downgraded = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/setup/status")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(downgraded, [10, 1, 2, 3]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let login_https = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header("host", HOST)
        .header("origin", format!("https://{HOST}"))
        .header("x-forwarded-proto", "https")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "username": "operator",
                "password": "password-tls-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(login_https, [10, 1, 2, 3]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let raw_secure = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(raw_secure.contains("; Secure"));

    let (cookie, j) = cookie_and_json(res).await;
    let cookie = cookie.unwrap();
    let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

    // Logout over trusted HTTPS proxy also emits `; Secure` on the clearing cookie.
    let logout_https = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout")
        .header("host", HOST)
        .header("origin", format!("https://{HOST}"))
        .header("x-forwarded-proto", "https")
        .header("cookie", format!("{SESSION_COOKIE}={cookie}"))
        .header("x-csrf-token", &csrf)
        .body(Body::empty())
        .unwrap();
    let res = app
        .clone()
        .oneshot(with_peer(logout_https, [10, 1, 2, 3]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let raw_clear = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(raw_clear.contains("; Secure"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f17_totp_mfa_enrollment_login_recovery_and_cli_reset() {
    let state = test_state(Some("tok-f17-mfa"));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f17-mfa").await;

    // 1. Initial MFA status is disabled
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/account/mfa",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["enabled"], false);
    assert_eq!(j["data"]["pending"], false);

    // 2. Enroll requires CSRF
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/enroll",
            Some(&cookie),
            None,
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 3. Start enrollment -> returns secret_base32 & otpauth_uri
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/enroll",
            Some(&cookie),
            Some(&csrf),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    let secret_b32 = j["data"]["secret_base32"].as_str().unwrap().to_string();
    let uri = j["data"]["otpauth_uri"].as_str().unwrap().to_string();
    assert!(uri.starts_with("otpauth://totp/"));
    let qr = j["data"]["qr_svg_data_uri"].as_str().unwrap();
    let qr_b64 = qr
        .strip_prefix("data:image/svg+xml;base64,")
        .expect("qr_svg_data_uri must be a base64 SVG data URI");
    assert!(qr_b64.len() > 100);
    let raw_secret = accounts::base32_decode(&secret_b32).unwrap();

    // 4. Confirm with wrong OTP fails 401
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/confirm",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "code": "000000" })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 5. Confirm with valid OTP enables MFA and returns 8 recovery codes
    let valid_code = accounts::totp_code_at_ms(&raw_secret, now_ms());
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/confirm",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "code": valid_code })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["status"]["enabled"], true);
    let recovery_codes: Vec<String> = j["data"]["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery_codes.len(), accounts::MFA_RECOVERY_CODE_COUNT);

    // 6. Login without OTP/recovery code is rejected with 401 mfa_required
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "mfa_required");

    // 7. Login with invalid OTP is rejected with 401 invalid_mfa_code
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password",
                "otp": "999999"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "invalid_mfa_code");

    // 8. Login with valid one-time recovery code succeeds, reuse fails
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password",
                "recovery_code": recovery_codes[0]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (login_cookie, j) = cookie_and_json(res).await;
    assert!(login_cookie.is_some());
    assert_eq!(j["data"]["user"]["mfa_enabled"], true);

    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password",
                "recovery_code": recovery_codes[0]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 9. CLI --reset-mfa disables MFA and revokes active sessions
    let revoked = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::reset_mfa_cli(conn.conn(), "operator", now_ms()).unwrap()
    };
    assert!(revoked >= 2);

    // Old session cookie is now unauthorized
    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/me",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Login without OTP now succeeds again
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["user"]["mfa_enabled"], false);
}

#[tokio::test]
async fn f18_system_backup_and_restore_api_end_to_end() {
    let state = test_state(Some("tok-f18-bak"));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f18-bak").await;

    // Seed an encrypted secret so restore verifies AEAD decryption too
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::secrets::put_secret(
            conn.conn(),
            &state.runtime.master_key.key,
            1,
            mcp_studio_storage::secrets::SecretOwnerType::Tunnel,
            "ws-dev-0001",
            "token",
            b"api-backup-secret-value-777",
            now_ms(),
        )
        .unwrap();
    }

    // 1. Path traversal in backup bundle name rejected with 422 invalid_path
    let bad = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/backup",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "name": "../escape" })),
        ))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let (_, bad_j) = cookie_and_json(bad).await;
    assert_eq!(bad_j["error"]["code"], "invalid_path");

    let uniq = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let snap_name = format!("snap-{uniq}");
    let corrupt_name = format!("snap-corrupt-{uniq}");

    // 2. Create backup bundle -> 201 Created, zero master.key or plaintext secret leakage
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/backup",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "name": snap_name })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["data"]["name"], snap_name);
    assert_eq!(
        j["data"]["manifest"]["schema_epoch"],
        mcp_studio_storage::db::SCHEMA_EPOCH
    );
    assert_eq!(j["data"]["manifest"]["key_version"], 1);
    let bundle_dir = std::path::PathBuf::from(j["data"]["bundle_dir"].as_str().unwrap());
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("snapshot.db").is_file());
    assert!(!bundle_dir.join("master.key").exists());

    // 3. Mutate account display_name after backup
    let patch = app
        .clone()
        .oneshot(req(
            Method::PATCH,
            "/api/v1/account",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "display_name": "Changed After Backup" })),
        ))
        .await
        .unwrap();
    assert_eq!(patch.status(), StatusCode::OK);

    // 4. Restore from snap_name -> 200 OK, display_name reverts to "Op" and secret verified
    let rest = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/restore",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "name": snap_name })),
        ))
        .await
        .unwrap();
    assert_eq!(rest.status(), StatusCode::OK);
    let (_, rest_j) = cookie_and_json(rest).await;
    assert_eq!(rest_j["data"]["verified_secrets"], 1);
    let pre_restore_path = rest_j["data"]["pre_restore_backup"]
        .as_str()
        .map(std::path::PathBuf::from)
        .unwrap();

    let acc = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/account",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(acc.status(), StatusCode::OK);
    let (_, acc_j) = cookie_and_json(acc).await;
    assert_eq!(acc_j["data"]["user"]["display_name"], "Op");

    // 5. Corrupt snapshot in a copied bundle -> 422 corrupt_backup
    let corrupt_dir = bundle_dir.parent().unwrap().join(&corrupt_name);
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    std::fs::copy(
        bundle_dir.join("manifest.json"),
        corrupt_dir.join("manifest.json"),
    )
    .unwrap();
    let mut bytes = std::fs::read(bundle_dir.join("snapshot.db")).unwrap();
    bytes[0] ^= 0xFF;
    std::fs::write(corrupt_dir.join("snapshot.db"), bytes).unwrap();

    let bad_rest = app
        .oneshot(req(
            Method::POST,
            "/api/v1/system/restore",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "name": corrupt_name })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_rest.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let (_, bad_rest_j) = cookie_and_json(bad_rest).await;
    assert_eq!(bad_rest_j["error"]["code"], "corrupt_backup");

    std::fs::remove_dir_all(&bundle_dir).ok();
    std::fs::remove_dir_all(&corrupt_dir).ok();
    std::fs::remove_file(&pre_restore_path).ok();
}

#[tokio::test]
async fn f21_t2_system_replication_export_preview_apply_and_conflicts() {
    let st_a = test_state(Some("tok-f21-a"));
    let app_a = router(st_a.clone());
    let (cookie_a, csrf_a) = setup_operator(&app_a, "tok-f21-a").await;

    let st_b = test_state(Some("tok-f21-b"));
    let app_b = router(st_b.clone());
    let (cookie_b, csrf_b) = setup_operator(&app_b, "tok-f21-b").await;

    // Seed Machine A with a workspace + project memory + global memory.
    let ws_a_id = {
        let conn = mcp_studio_core::lock(&st_a.runtime.db);
        let ws = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "repl-alpha".into(),
                title: "Repl Alpha".into(),
                description: "Synced workspace".into(),
                project_dir: "/machine-a/secret-local-path".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-repl-alpha".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: "Follow replication rules".into(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            2_000,
        )
        .unwrap();
        mcp_studio_storage::memories::write(
            conn.conn(),
            &ws.id,
            mcp_studio_storage::memories::SCOPE_PROJECT,
            "design",
            "v1-from-a",
            false,
            2_100,
        )
        .unwrap();
        mcp_studio_storage::memories::write(
            conn.conn(),
            "",
            mcp_studio_storage::memories::SCOPE_GLOBAL,
            "rules",
            "global-v1",
            false,
            2_200,
        )
        .unwrap();
        ws.id
    };

    let sync_key = "cross-machine-sync-passphrase-2026!";

    // 1. Export encrypted delta from Machine A
    let exp = app_a
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/export",
            Some(&cookie_a),
            Some(&csrf_a),
            Some(json!({
                "sync_key": sync_key,
                "source_machine_id": "machine-a",
                "since_ts": 0
            })),
        ))
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let (_, exp_j) = cookie_and_json(exp).await;
    assert_eq!(exp_j["data"]["summary"]["workspaces_exported"], 2);
    assert_eq!(exp_j["data"]["summary"]["memories_exported"], 2);
    let envelope = exp_j["data"]["envelope"].clone();

    // 2. Wrong sync key rejected on Machine B (422 replication_auth_failed)
    let bad_key = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/preview",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": "wrong-passphrase-999!",
                "envelope": envelope
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_key.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let (_, bad_j) = cookie_and_json(bad_key).await;
    assert_eq!(bad_j["error"]["code"], "replication_auth_failed");

    // 3. Preview on Machine B reports 3 fast_forward items without mutating DB
    let prev = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/preview",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": envelope
            })),
        ))
        .await
        .unwrap();
    assert_eq!(prev.status(), StatusCode::OK);
    let (_, prev_j) = cookie_and_json(prev).await;
    assert_eq!(prev_j["data"]["report"]["applied"], false);
    assert_eq!(prev_j["data"]["report"]["fast_forward"], 3);
    assert_eq!(prev_j["data"]["report"]["conflicts"], 0);

    // 4. Apply on Machine B -> 200 OK, idempotent replay -> unchanged: 3
    let app_res = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/apply",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": envelope,
                "strategy": "abort_on_conflict"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(app_res.status(), StatusCode::OK);
    let (_, app_j) = cookie_and_json(app_res).await;
    assert_eq!(app_j["data"]["report"]["applied"], true);
    assert_eq!(app_j["data"]["report"]["fast_forward"], 3);

    let replay = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/apply",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": envelope,
                "strategy": "abort_on_conflict"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let (_, rep_j) = cookie_and_json(replay).await;
    assert_eq!(rep_j["data"]["report"]["unchanged"], 4);
    assert_eq!(rep_j["data"]["report"]["fast_forward"], 0);

    // 5. Divergent edits on Machine A and Machine B -> conflict resolution strategies
    {
        let conn_a = mcp_studio_core::lock(&st_a.runtime.db);
        mcp_studio_storage::memories::write(
            conn_a.conn(),
            &ws_a_id,
            mcp_studio_storage::memories::SCOPE_PROJECT,
            "design",
            "v2-remote",
            false,
            5_000,
        )
        .unwrap();
    }
    let ws_b_id = {
        let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
        let ws_b = mcp_studio_storage::workspaces::get_by_slug(conn_b.conn(), "repl-alpha")
            .unwrap()
            .unwrap();
        assert_eq!(ws_b.project_dir, "");
        mcp_studio_storage::memories::write(
            conn_b.conn(),
            &ws_b.id,
            mcp_studio_storage::memories::SCOPE_PROJECT,
            "design",
            "v2-local",
            false,
            5_100,
        )
        .unwrap();
        ws_b.id
    };

    let exp2 = app_a
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/export",
            Some(&cookie_a),
            Some(&csrf_a),
            Some(json!({
                "sync_key": sync_key,
                "source_machine_id": "machine-a",
                "since_ts": 4_000
            })),
        ))
        .await
        .unwrap();
    let (_, exp2_j) = cookie_and_json(exp2).await;
    let delta_env = exp2_j["data"]["envelope"].clone();

    // 5a. abort_on_conflict -> 409 replication_conflict
    let aborted = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/apply",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": delta_env,
                "strategy": "abort_on_conflict"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(aborted.status(), StatusCode::CONFLICT);
    let (_, ab_j) = cookie_and_json(aborted).await;
    assert_eq!(ab_j["error"]["code"], "replication_conflict");

    // 5b. prefer_local -> 200 OK, keeps v2-local
    let kept = app_b
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/apply",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": delta_env,
                "strategy": "prefer_local"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(kept.status(), StatusCode::OK);
    {
        let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
        let m = mcp_studio_storage::memories::read(
            conn_b.conn(),
            &ws_b_id,
            mcp_studio_storage::memories::SCOPE_PROJECT,
            "design",
        )
        .unwrap()
        .unwrap();
        assert_eq!(m.content, "v2-local");
    }

    // 5c. prefer_remote -> 200 OK, overwrites with v2-remote
    let over = app_b
        .oneshot(req(
            Method::POST,
            "/api/v1/system/replication/apply",
            Some(&cookie_b),
            Some(&csrf_b),
            Some(json!({
                "sync_key": sync_key,
                "envelope": delta_env,
                "strategy": "prefer_remote"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::OK);
    {
        let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
        let m = mcp_studio_storage::memories::read(
            conn_b.conn(),
            &ws_b_id,
            mcp_studio_storage::memories::SCOPE_PROJECT,
            "design",
        )
        .unwrap()
        .unwrap();
        assert_eq!(m.content, "v2-remote");
    }
}

#[tokio::test]
async fn f23_control_plane_account_and_workspace_profile_api() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_f23_ctrl_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let st = test_state(Some("tok-f23-ctrl"));
    let app = router(st.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f23-ctrl").await;

    let ws_id = {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f23-ctrl".into(),
                title: "F23 Ctrl Workspace".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().to_string(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "f23-ctrl".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            3_000,
        )
        .unwrap()
        .id
    };

    // 1. PUT /api/v1/account/profile (global SQLite user profile)
    let put_u = app
        .clone()
        .oneshot(req(
            Method::PUT,
            "/api/v1/account/profile",
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "role": "tech_lead",
                "engineering_maturity": "staff_rust",
                "autonomy_level": "execute_first",
                "negative_constraints": ["No premature abstractions"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(put_u.status(), StatusCode::OK);
    let (_, put_u_j) = cookie_and_json(put_u).await;
    assert_eq!(put_u_j["data"]["user_profile"]["role"], "tech_lead");

    // 2. PUT /api/v1/workspaces/{id}/profile (Tier 0 .knowledges/project-profile.md)
    let put_p = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &format!("/api/v1/workspaces/{ws_id}/profile"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "project_type": "cli",
                "phase": "dev",
                "stack_familiarity": "expert",
                "principles": ["KISS", "YAGNI", "Zero-Unwrap"],
                "audit_cadence": "every_change",
                "dod_preset": "strict_dev"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(put_p.status(), StatusCode::OK);
    assert!(dir.join(".knowledges/project-profile.md").is_file());

    // 3. Record audit change -> GET returns audit_due=true -> POST audit-done resets it
    {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        mcp_studio_storage::profile::record_workspace_audit_change(conn.conn(), &ws_id, 3_500)
            .unwrap();
    }
    let get_p = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/profile"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(get_p.status(), StatusCode::OK);
    let (_, get_p_j) = cookie_and_json(get_p).await;
    assert_eq!(get_p_j["data"]["audit_due"], true);
    assert!(
        get_p_j["data"]["compact_digest"]
            .as_str()
            .unwrap()
            .contains("role=tech_lead")
    );

    let done_res = app
        .clone()
        .oneshot(req(
            Method::POST,
            &format!("/api/v1/workspaces/{ws_id}/profile/audit-done"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(done_res.status(), StatusCode::OK);
    let (_, done_j) = cookie_and_json(done_res).await;
    assert_eq!(done_j["data"]["audit_due"], false);
    assert_eq!(done_j["data"]["changes_since_audit"], 0);

    // 4. DELETE /api/v1/account/profile clears user profile and skip state (requires CSRF)
    let del_nocsrf = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            "/api/v1/account/profile",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(del_nocsrf.status(), StatusCode::FORBIDDEN);

    let del_ok = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            "/api/v1/account/profile",
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);
    let (_, del_j) = cookie_and_json(del_ok).await;
    assert_eq!(del_j["data"]["configured"], false);
    assert_eq!(del_j["data"]["user_profile_skipped"], false);

    let get_u = app
        .oneshot(req(
            Method::GET,
            "/api/v1/account/profile",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(get_u.status(), StatusCode::OK);
    let (_, get_u_j) = cookie_and_json(get_u).await;
    assert!(get_u_j["data"]["user_profile"].is_null());
    assert_eq!(get_u_j["data"]["user_profile_skipped"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn f24_control_plane_multi_auth_crud_and_validation() {
    let st = test_state(Some("tok-f24-ctrl"));
    let app = router(st.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f24-ctrl").await;

    let ws_id = {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f24-multi".into(),
                title: "F24 Multi Auth".into(),
                description: String::new(),
                project_dir: "/tmp/f24-multi".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "f24-multi".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            4_000,
        )
        .unwrap()
        .id
    };

    // 1. Invalid: none with applies_to="all" rejected 422
    let bad_none = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &format!("/api/v1/workspaces/{ws_id}/auth"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "auth_methods": [
                    { "method": "none", "applies_to": "all", "enabled": true }
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_none.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Valid: bearer (all) + oauth (public_only) + none (local_only)
    let put_ok = app
        .clone()
        .oneshot(req(
            Method::PUT,
            &format!("/api/v1/workspaces/{ws_id}/auth"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "auth_methods": [
                    { "method": "bearer", "applies_to": "all", "enabled": true },
                    { "method": "oauth", "applies_to": "public_only", "enabled": true },
                    { "method": "none", "applies_to": "local_only", "enabled": true }
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(put_ok.status(), StatusCode::OK);
    let (_, put_j) = cookie_and_json(put_ok).await;
    assert_eq!(put_j["data"]["auth_methods"].as_array().unwrap().len(), 3);

    // 3. GET /api/v1/workspaces/{id}/auth returns all 3 methods
    let get_ok = app
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/auth"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(get_ok.status(), StatusCode::OK);
    let (_, get_j) = cookie_and_json(get_ok).await;
    let methods = get_j["data"]["auth_methods"].as_array().unwrap();
    assert_eq!(methods.len(), 3);
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "bearer" && m["applies_to"] == "all")
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "oauth" && m["applies_to"] == "public_only")
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "none" && m["applies_to"] == "local_only")
    );
}

#[tokio::test]
async fn f26_guard_admits_configured_public_origin() {
    let cfg = crate::config::Config {
        control_plane_public_origin: Some("https://studio.example.com".into()),
        ..Default::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-cp-puborigin-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
    mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
        .unwrap();
    let runtime = crate::tools::ToolRuntime::new(db, 60_000);
    let state = crate::http::build_state(
        &cfg,
        &dir.to_string_lossy(),
        runtime,
        Some("tok-pub-1"),
        Arc::new(Logger::new(crate::config::Level::Error)),
    );
    let app = router(state);

    let allowed = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/setup/status")
        .header("host", "studio.example.com")
        .header("origin", "https://studio.example.com")
        .body(Body::empty())
        .unwrap();
    let res_ok = app.clone().oneshot(allowed).await.unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);

    let foreign_host = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/setup/status")
        .header("host", "evil.example.com")
        .body(Body::empty())
        .unwrap();
    let res_bad_host = app.clone().oneshot(foreign_host).await.unwrap();
    assert_eq!(res_bad_host.status(), StatusCode::FORBIDDEN);

    let foreign_origin = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/setup/status")
        .header("host", "studio.example.com")
        .header("origin", "https://evil.example.com")
        .body(Body::empty())
        .unwrap();
    let res_bad_orig = app.oneshot(foreign_origin).await.unwrap();
    assert_eq!(res_bad_orig.status(), StatusCode::FORBIDDEN);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn wildcard_bind_allows_loopback_and_ip_literals_but_rejects_foreign_domains() {
    let cfg = crate::config::Config {
        control_plane_host: "0.0.0.0".into(),
        control_plane_port: 8787,
        ..Default::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-cp-wildcard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
    mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
        .unwrap();
    let runtime = crate::tools::ToolRuntime::new(db, 60_000);
    let state = crate::http::build_state(
        &cfg,
        &dir.to_string_lossy(),
        runtime,
        Some("tok-wildcard-1"),
        Arc::new(Logger::new(crate::config::Level::Error)),
    );
    let app = router(state);

    assert_eq!(
        acceptable_hosts("LOCALHOST"),
        mcp_studio_core::LOOPBACK_HOSTS.to_vec()
    );
    assert_eq!(acceptable_hosts("127.0.0.2"), vec!["127.0.0.2"]);

    // Container healthcheck / port-mapped loopback / Kubernetes pod IP probe all pass
    for host in [
        "127.0.0.1:8787",
        "127.0.0.1:18787",
        "localhost:8787",
        "LOCALHOST:18787",
        "[::1]:8787",
        "10.244.1.23:8787",
    ] {
        let origin = format!("http://{host}");
        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/readyz")
            .header("host", host)
            .header("origin", origin)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "expected OK for {host}");
    }

    // Foreign domain (DNS rebinding) is still rejected
    let bad_host = Request::builder()
        .method(Method::GET)
        .uri("/readyz")
        .header("host", "evil.invalid:8787")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_host).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let bad_origin = Request::builder()
        .method(Method::GET)
        .uri("/readyz")
        .header("host", "127.0.0.1:8787")
        .header("origin", "http://evil.invalid:8787")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(bad_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f26_oauth_dcr_clients_list_and_delete_workspace_and_proxy() {
    let st = test_state(Some("tok-f26-dcr"));
    let app = router(st.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f26-dcr").await;
    let ws_id = crate::auth::default_workspace().to_string();
    let now = now_ms();

    // Seed 1 workspace DCR client + active refresh token, and 1 proxy DCR client + active refresh token.
    let (ws_cid, px_id, px_cid) = {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        let wc = token_repo::create_dynamic_client(
            conn.conn(),
            &token_repo::NewDynamicOAuthClient {
                workspace_id: &ws_id,
                client_name: "Test Inspector WS",
                redirect_uris: &["https://inspector.example/cb".into()],
                grant_types: &["authorization_code".into(), "refresh_token".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &["tools:read".into()],
                now,
            },
        )
        .unwrap();
        token_repo::store_refresh_token(
            conn.conn(),
            &token_repo::NewRefreshToken {
                raw_token: "rt-ws-del-1",
                workspace_id: &ws_id,
                client_id: &wc.client_id,
                user_id: 1,
                scopes: &["tools:read".into()],
                resource: None,
                single_session: false,
                expires_at: now + token_repo::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now,
                pepper: &st.runtime.master_key.key[..],
            },
        )
        .unwrap();

        let px = mcp_studio_storage::proxy_hub::create_proxy(
            conn.conn(),
            &mcp_studio_storage::proxy_hub::NewProxyInstance {
                slug: Some("f26-dcr-px".into()),
                title: "F26 DCR Proxy".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                target_url: "127.0.0.1:19999".into(),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        let pc = mcp_studio_storage::proxy_hub::create_dynamic_client(
            conn.conn(),
            &token_repo::NewDynamicOAuthClient {
                workspace_id: &px.id,
                client_name: "Test Inspector PX",
                redirect_uris: &["https://inspector.example/cb".into()],
                grant_types: &["authorization_code".into(), "refresh_token".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now,
            },
        )
        .unwrap();
        mcp_studio_storage::proxy_hub::store_refresh_token(
            conn.conn(),
            &token_repo::NewRefreshToken {
                raw_token: "rt-px-del-1",
                workspace_id: &px.id,
                client_id: &pc.client_id,
                user_id: 1,
                scopes: &[],
                resource: None,
                single_session: false,
                expires_at: now + token_repo::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now,
                pepper: &st.runtime.master_key.key[..],
            },
        )
        .unwrap();
        (wc.client_id, px.id, pc.client_id)
    };

    // 1. Workspace DCR clients list -> contains seeded client
    let ws_list = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/oauth/clients"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(ws_list.status(), StatusCode::OK);
    let (_, ws_list_j) = cookie_and_json(ws_list).await;
    assert_eq!(ws_list_j["data"].as_array().unwrap().len(), 1);
    assert_eq!(ws_list_j["data"][0]["client_id"], ws_cid);

    // Delete without CSRF -> 403
    let ws_del_nocsrf = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(ws_del_nocsrf.status(), StatusCode::FORBIDDEN);

    // Delete with CSRF -> 200 & revokes active refresh tokens
    let ws_del = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(ws_del.status(), StatusCode::OK);
    let ws_del_again = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(ws_del_again.status(), StatusCode::NOT_FOUND);

    // 2. Proxy DCR clients list & delete -> 200, second delete -> 404
    let px_list = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/proxies/{px_id}/oauth/clients"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(px_list.status(), StatusCode::OK);
    let (_, px_list_j) = cookie_and_json(px_list).await;
    assert_eq!(px_list_j["clients"].as_array().unwrap().len(), 1);
    assert_eq!(px_list_j["clients"][0]["client_id"], px_cid);

    let px_del = app
        .clone()
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/proxies/{px_id}/oauth/clients/{px_cid}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(px_del.status(), StatusCode::OK);

    let px_del_again = app
        .oneshot(req(
            Method::DELETE,
            &format!("/api/v1/proxies/{px_id}/oauth/clients/{px_cid}"),
            Some(&cookie),
            Some(&csrf),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(px_del_again.status(), StatusCode::NOT_FOUND);

    // Verify refresh tokens for both deleted clients were revoked
    let conn = mcp_studio_core::lock(&st.runtime.db);
    assert!(
        token_repo::list_refresh_tokens(conn.conn(), &ws_id)
            .unwrap()
            .is_empty()
    );
    assert!(
        mcp_studio_storage::proxy_hub::list_refresh_tokens(conn.conn(), &px_id)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ws_knowledges_list_and_read_file_with_traversal_guard() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_knl_viewer_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join(".knowledges/features")).unwrap();
    std::fs::create_dir_all(dir.join(".knowledges/.knl-data")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/main.rs"),
        "fn main() {}
",
    )
    .unwrap();
    std::fs::write(
        dir.join(".knowledges/features/auth_prd.md"),
        "# Auth PRD

- OAuth 2.1
",
    )
    .unwrap();
    std::fs::write(dir.join(".knowledges/.knl-data/internal.bin"), "secret").unwrap();
    crate::knowledges::write_project_profile(&dir, &Default::default(), now_ms()).unwrap();

    let st = test_state(Some("tok-knl-view"));
    let app = router(st.clone());
    let (cookie, _csrf) = setup_operator(&app, "tok-knl-view").await;

    let ws_id = {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "knl-view-ws".into(),
                title: "Knowledge Viewer WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().to_string(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "knl-view-ws".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap()
        .id
    };

    // 1. GET /api/v1/workspaces/{id}/knowledges lists files (excluding .knl-data) + metadata badges
    let list_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/knowledges"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let (_, list_j) = cookie_and_json(list_res).await;
    assert_eq!(list_j["data"]["project_mode"], "brownfield");
    assert_eq!(list_j["data"]["project_profile_ready"], true);
    assert_eq!(list_j["data"]["tier1_ready"], true);
    let files: Vec<String> = list_j["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(files.contains(&".knowledges/project-profile.md".to_string()));
    assert!(files.contains(&".knowledges/features/auth_prd.md".to_string()));
    assert!(!files.iter().any(|f| f.contains(".knl-data")));

    // 2. GET /api/v1/workspaces/{id}/knowledges/file reads existing doc
    let read_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!(
                "/api/v1/workspaces/{ws_id}/knowledges/file?path=.knowledges/features/auth_prd.md"
            ),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(read_res.status(), StatusCode::OK);
    let (_, read_j) = cookie_and_json(read_res).await;
    assert_eq!(read_j["data"]["path"], ".knowledges/features/auth_prd.md");
    assert!(
        read_j["data"]["content"]
            .as_str()
            .unwrap()
            .contains("# Auth PRD")
    );

    // 3. Missing file returns 404
    let miss_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!(
                "/api/v1/workspaces/{ws_id}/knowledges/file?path=.knowledges/does-not-exist.md"
            ),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(miss_res.status(), StatusCode::NOT_FOUND);

    // 4. Path traversal outside .knowledges/ is rejected with 400
    let trav_res = app
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/knowledges/file?path=../../src/main.rs"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(trav_res.status(), StatusCode::BAD_REQUEST);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn ws_custom_knowledge_dir_and_non_dot_warning_e2e() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_custom_kdir_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join(".specs/features")).unwrap();
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        dir.join(".specs/features/billing_prd.md"),
        "# Billing PRD\n\n- Subscription invoices\n",
    )
    .unwrap();
    std::fs::write(dir.join("docs/guide.md"), "# User Guide\n").unwrap();
    crate::knowledges::write_project_profile_in(&dir, ".specs", &Default::default(), now_ms())
        .unwrap();

    let st = test_state(Some("tok-custom-kdir"));
    let app = router(st.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-custom-kdir").await;

    let ws_id = {
        let conn = mcp_studio_core::lock(&st.runtime.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "custom-kdir-ws".into(),
                title: "Custom Kdir WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().to_string(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "custom-kdir-ws".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap()
        .id
    };

    // 1. Switch workspace knowledge_dir to dot-prefixed `.specs` -> 200 OK, no warning
    let patch_specs = app
        .clone()
        .oneshot(req(
            Method::PATCH,
            &format!("/api/v1/workspaces/{ws_id}"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "knowledge_dir": ".specs" })),
        ))
        .await
        .unwrap();
    assert_eq!(patch_specs.status(), StatusCode::OK);
    let (_, patch_j) = cookie_and_json(patch_specs).await;
    assert_eq!(patch_j["data"]["knowledge_dir"], ".specs");
    assert!(patch_j["data"]["knowledge_dir_warning"].is_null());

    // 2. Knowledges viewer lists and reads from `.specs/`
    let list_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/knowledges"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let (_, list_j) = cookie_and_json(list_res).await;
    assert_eq!(list_j["data"]["knowledge_dir"], ".specs");
    assert!(list_j["data"]["knowledge_dir_warning"].is_null());
    assert_eq!(list_j["data"]["project_profile_ready"], true);
    let files: Vec<String> = list_j["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(files.contains(&".specs/project-profile.md".to_string()));
    assert!(files.contains(&".specs/features/billing_prd.md".to_string()));

    let read_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!(
                "/api/v1/workspaces/{ws_id}/knowledges/file?path=.specs/features/billing_prd.md"
            ),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(read_res.status(), StatusCode::OK);
    let (_, read_j) = cookie_and_json(read_res).await;
    assert!(
        read_j["data"]["content"]
            .as_str()
            .unwrap()
            .contains("# Billing PRD")
    );

    // 3. Non-dot folder (`docs`) is allowed with an explicit advisory warning
    let patch_docs = app
        .clone()
        .oneshot(req(
            Method::PATCH,
            &format!("/api/v1/workspaces/{ws_id}"),
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "knowledge_dir": "docs" })),
        ))
        .await
        .unwrap();
    assert_eq!(patch_docs.status(), StatusCode::OK);
    let (_, docs_j) = cookie_and_json(patch_docs).await;
    assert_eq!(docs_j["data"]["knowledge_dir"], "docs");
    assert!(
        docs_j["data"]["knowledge_dir_warning"]
            .as_str()
            .unwrap()
            .contains("end-user and API documentation")
    );

    let list_docs = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{ws_id}/knowledges"),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(list_docs.status(), StatusCode::OK);
    let (_, list_docs_j) = cookie_and_json(list_docs).await;
    assert_eq!(list_docs_j["data"]["knowledge_dir"], "docs");
    assert!(list_docs_j["data"]["knowledge_dir_warning"].is_string());

    // 4. Reserved / traversal paths are still strictly rejected with 422
    for bad in [".git", "../escape", "node_modules", "/etc"] {
        let bad_res = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                &format!("/api/v1/workspaces/{ws_id}"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "knowledge_dir": bad })),
            ))
            .await
            .unwrap();
        assert_eq!(
            bad_res.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for knowledge_dir={bad:?}"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn live_workspaces_cache_reclaim_clears_stale_or_under_pressure() {
    use mcp_studio_core::resources::PressureLevel;
    let state = test_state(None);
    {
        let mut cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
        *cache = Some((10_000, Vec::new()));
    }
    // Fresh entry is kept at Normal/Tight.
    assert!(
        !state
            .control
            .reclaim_live_workspaces_cache(PressureLevel::Tight, 11_000)
    );
    // Stale entry (>= 2000ms) is reclaimed at Tight.
    assert!(
        state
            .control
            .reclaim_live_workspaces_cache(PressureLevel::Tight, 12_000)
    );
    assert!(
        !state
            .control
            .reclaim_live_workspaces_cache(PressureLevel::Tight, 12_000)
    );

    // Fresh entry is unconditionally reclaimed at Contention / Critical.
    {
        let mut cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
        *cache = Some((20_000, Vec::new()));
    }
    assert!(
        state
            .control
            .reclaim_live_workspaces_cache(PressureLevel::Contention, 20_100)
    );
}

#[tokio::test]
async fn f41_t41_3_tunnel_hosts_dashboard_assets_and_csp_cleanliness() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for needle in [
        r#"data-nav="tunnel-hosts""#,
        r#"id="nav-tunnel-hosts-count""#,
        r#"id="page-tunnel-hosts""#,
        r#"id="th-scope-filter""#,
        r#"value="tunnel_host""#,
        r#"value="all_managed""#,
        r#"id="modal-tunnel-host""#,
        r#"id="modal-tunnel-host-delete""#,
        r#"id="th-form""#,
        r#"/assets/js/tunnel-hosts.js""#,
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }

    let js_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/js/tunnel-hosts.js")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_res.status(), StatusCode::OK);
    assert_eq!(
        js_res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    let js = String::from_utf8(
        js_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "localStorage",
        "sessionStorage",
        "eval(",
    ] {
        assert!(
            !js.contains(banned),
            "tunnel-hosts.js contains banned CSP token {banned}"
        );
    }
    assert!(js.contains("/api/v1/tunnel-hosts"));
    assert!(js.contains("all_managed"));
    assert!(js.contains("loadTunnelHosts"));
    assert!(js.contains("bindTunnelHosts"));
}

#[tokio::test]
async fn f42_dashboard_raw_assets_served_and_csp_safe() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for needle in [
        r#"data-tab="raw-assets""#,
        r#"id="ws-tab-raw-assets-count""#,
        r#"id="tab-raw-assets""#,
        r#"id="ra-disabled-banner""#,
        r#"id="ra-quota-bar""#,
        r#"id="ra-git-warning""#,
        r#"id="ra-dropzone""#,
        r#"id="ra-upload-conflict""#,
        r#"value="reject" selected"#,
        r#"id="ra-html-frame" class="ra-html-frame" sandbox="""#,
        r#"id="ra-video-player""#,
        r#"id="modal-ra-rename""#,
        r#"id="modal-ra-delete""#,
        r#"id="ra-view-glb""#,
        r#"/assets/vendor/three-glb-viewer.js""#,
        r#"/assets/js/raw-assets.js""#,
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }
    assert!(!html.contains("allow-scripts"));
    assert!(!html.contains("allow-same-origin"));

    let vendor_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/vendor/three-glb-viewer.js")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vendor_res.status(), StatusCode::OK);
    let vendor_csp = vendor_res
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(vendor_csp.contains("script-src 'self'"), "csp={vendor_csp}");
    assert!(
        vendor_csp.contains("img-src 'self' data: blob:"),
        "csp={vendor_csp}"
    );
    assert!(
        vendor_csp.contains("connect-src 'self' blob:"),
        "csp={vendor_csp}"
    );
    let vendor_js = String::from_utf8(
        vendor_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(vendor_js.contains("McpGlbViewer"));
    assert!(vendor_js.contains("three@0.174.0"));

    let js_res = app
        .oneshot(
            Request::builder()
                .uri("/assets/js/raw-assets.js")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_res.status(), StatusCode::OK);
    assert_eq!(
        js_res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    let js = String::from_utf8(
        js_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "localStorage",
        "sessionStorage",
        "eval(",
        "new Function",
        "http://",
        "https://",
        ".style.",
        "catch {}",
        "catch{}",
    ] {
        assert!(
            !js.contains(banned),
            "raw-assets.js contains banned token {banned}"
        );
    }
    assert!(js.contains("XMLHttpRequest"));
    assert!(js.contains("upload.onprogress"));
    assert!(js.contains("loadWorkspaceRawAssets"));
    assert!(js.contains("bindRawAssets"));
    assert!(js.contains("handleRawAssetsUpdatedSse"));
    assert!(js.contains("raComputeDisabledReason"));
    assert!(js.contains("raApplyDisabledState"));
    assert!(js.contains("project_dir_trusted"));
    assert!(js.contains("/raw-assets"));
}

#[tokio::test]
async fn f37_dashboard_documentation_assets_and_i18n_served() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(r#"data-nav="docs""#));
    assert!(html.contains(r#"id="page-docs""#));
    assert!(html.contains(r#"/assets/js/docs-en.js"#));
    assert!(html.contains(r#"/assets/js/docs-id.js"#));
    assert!(html.contains(r#"/assets/js/docs.js"#));

    for (uri, needle) in [
        ("/assets/js/docs-en.js", "getting-started"),
        ("/assets/js/docs-id.js", "getting-started"),
        ("/assets/js/docs.js", "openDocsRoute"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
        assert_eq!(
            res.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/javascript; charset=utf-8")
        );
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(body.contains(needle), "asset {uri} missing {needle}");
    }
}

#[tokio::test]
async fn as_c_dashboard_agent_support_ui_and_docs_served() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for needle in [
        r#"data-settings-tab="agent-support""#,
        r#"id="settings-tab-agent-support""#,
        r#"id="agent-support-form""#,
        r#"name="app_id""#,
        r#"name="installation_id""#,
        r#"name="private_key""#,
        r#"name="allowed_repos""#,
        r#"name="default_labels""#,
        r#"id="agent-support-key-badge""#,
        r#"id="agent-support-key-masked""#,
        r#"id="agent-support-btn-test""#,
        r#"id="agent-support-btn-clear-key""#,
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }

    for (uri, needles) in [
        (
            "/assets/js/workspace-integrations.js",
            vec![
                "loadAgentSupportSettings",
                "saveAgentSupportSettings",
                "testAgentSupportConnection",
                "/api/control/agent-support",
                "/api/control/agent-support/test",
            ],
        ),
        (
            "/assets/js/bindings.js",
            vec![
                "agent-support-form",
                "agent-support-btn-test",
                "agent-support-btn-clear-key",
                "agent-support-github-app",
            ],
        ),
        (
            "/assets/js/docs-en.js",
            vec![
                "agent-support-github-app",
                "agent_support.create_issue",
                "Installation ID",
            ],
        ),
        (
            "/assets/js/docs-id.js",
            vec![
                "agent-support-github-app",
                "agent_support.create_issue",
                "Installation ID",
            ],
        ),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        for needle in needles {
            assert!(body.contains(needle), "asset {uri} missing {needle}");
        }
    }
}

#[tokio::test]
async fn g4b_dashboard_tool_groups_ui_and_docs_served() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for needle in [
        r#"name="tool_list_mode""#,
        r#"id="ws-tool-list-mode""#,
        r#"id="ws-tool-list-mode-summary""#,
        r#"value="grouped""#,
        r#"value="flat""#,
        "MCP Tool List Mode",
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }

    for (uri, needles) in [
        (
            "/assets/js/workspace.js",
            vec![
                "updateToolListModeSummary",
                "ws-tool-list-mode-summary",
                "tool_list_mode",
            ],
        ),
        (
            "/assets/js/bindings.js",
            vec![
                "wsEditForm.tool_list_mode",
                "updateToolListModeSummary",
                "tool_list_mode",
            ],
        ),
        (
            "/assets/js/docs-en.js",
            vec![
                "mcp-tool-groups",
                "group.tickets",
                "tools.schema",
                "tool_list_mode",
            ],
        ),
        (
            "/assets/js/docs-id.js",
            vec![
                "mcp-tool-groups",
                "group.tickets",
                "tools.schema",
                "tool_list_mode",
            ],
        ),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        for needle in needles {
            assert!(body.contains(needle), "asset {uri} missing {needle}");
        }
    }
}

#[tokio::test]
async fn f31_workspace_client_config_metadata_never_leaks_tokens_and_resolves_routes() {
    let state = test_state(Some("tok-f31-ws"));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-f31-ws").await;

    // Unauthenticated requests are rejected with 401
    let unauth = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{}/client-config", ws_id()),
            None,
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Mint an API token whose plaintext must never appear in GET /client-config
    let create_tok = app
        .clone()
        .oneshot(req(
            Method::POST,
            &format!("/api/v1/workspaces/{}/tokens", ws_id()),
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "name": "f31-secret-check",
                "scopes": ["tools:read", "virtual:write"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(create_tok.status(), StatusCode::CREATED);
    let (_, tok_j) = cookie_and_json(create_tok).await;
    let plaintext = tok_j["data"]["token"].as_str().unwrap().to_string();
    assert!(plaintext.starts_with("mcs_"));

    // Configure runtime actual_port (simulating port fallback) + primary & alias public domains
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::upsert_runtime(
            conn.conn(),
            &mcp_studio_storage::workspaces::WorkspaceRuntime {
                workspace_id: ws_id().to_string(),
                status: "running".to_string(),
                actual_port: Some(19876),
                pid: None,
                started_at: Some(now_ms()),
                last_error: None,
                updated_at: now_ms(),
            },
        )
        .unwrap();
        mcp_studio_storage::tunnels::add_domain(
            conn.conn(),
            ws_id(),
            "ws-primary.example.test",
            None,
            true,
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::tunnels::add_domain(
            conn.conn(),
            ws_id(),
            "ws-alias.example.test",
            None,
            false,
            now_ms(),
        )
        .unwrap();
    }

    let res = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{}/client-config", ws_id()),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, cfg_j) = cookie_and_json(res).await;
    let dumped = cfg_j.to_string();
    assert!(
        !dumped.contains(&plaintext),
        "stored plaintext token must never be leaked by /client-config"
    );
    assert_eq!(cfg_j["data"]["target_type"], "workspace");
    assert_eq!(cfg_j["data"]["effective_port"], 19876);
    let expected_local_base = format!("http://{}:19876", mcp_studio_core::DEFAULT_BIND_HOST);
    assert_eq!(
        cfg_j["data"]["local"]["streamable_url"],
        format!("{expected_local_base}/mcp")
    );
    assert_eq!(
        cfg_j["data"]["local"]["sse_url"],
        format!("{expected_local_base}/sse")
    );
    assert_eq!(
        cfg_j["data"]["public"]["streamable_url"],
        "https://ws-primary.example.test/mcp"
    );
    assert_eq!(
        cfg_j["data"]["public"]["all_base_urls"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        cfg_j["data"]["auth"]["token_placeholder"],
        "<PASTE_YOUR_MCS_TOKEN>"
    );
    assert_eq!(cfg_j["data"]["auth"]["active_token_count"], 1);
}

#[tokio::test]
async fn t_sh_4_ws_policy_get_fails_closed_on_corrupt_stored_policy() {
    let state = test_state(Some("tok-tsh4-pol"));
    let app = router(state.clone());
    let (cookie, _csrf) = setup_operator(&app, "tok-tsh4-pol").await;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::set_policy_dsl(
            conn.conn(),
            ws_id(),
            "{not-valid-policy-json",
            now_ms(),
        )
        .unwrap();
    }
    let res = app
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/workspaces/{}/policy", ws_id()),
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let (_, j) = cookie_and_json(res).await;
    assert_eq!(j["error"]["code"], "invalid_stored_policy");
    assert_eq!(
        state
            .runtime
            .metrics
            .persist_errors
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn webauthn_endpoints_enforce_origin_and_return_challenge_on_localhost() {
    let state = test_state(Some("tok-webauthn"));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-webauthn").await;

    // 1. List is initially empty.
    let list_res = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/account/webauthn",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let (_, list_j) = cookie_and_json(list_res).await;
    assert_eq!(list_j["data"]["items"], json!([]));

    // 2. Register start on raw IPv4 host (127.0.0.1) fails closed with 422.
    let ip_res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/webauthn/register/start",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "label": "Dev Key" })),
        ))
        .await
        .unwrap();
    assert_eq!(ip_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Register start on http://localhost:8787 returns challenge & state_id.
    let mut loc_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/account/webauthn/register/start")
        .header(header::HOST, "localhost:8787")
        .header(header::ORIGIN, "http://localhost:8787")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "label": "Laptop TouchID" }).to_string()))
        .unwrap();
    loc_req.extensions_mut().insert(RequestHttps(false));
    loc_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
    ));
    let ok_res = app.clone().oneshot(loc_req).await.unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);
    let (_, ok_j) = cookie_and_json(ok_res).await;
    assert_eq!(ok_j["data"]["rp_id"], "localhost");
    assert!(
        ok_j["data"]["state_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(ok_j["data"]["options"]["publicKey"]["challenge"].is_string());

    // 4. Embedded webauthn.js asset is served cleanly.
    let js_res = app
        .oneshot(
            Request::builder()
                .uri("/assets/js/webauthn.js")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_res.status(), StatusCode::OK);
}

#[test]
fn webauthn_counter_update_fails_closed_and_increments_persist_errors() {
    let state = test_state(Some("tok-webauthn-fail"));
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let before = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);

    // 1. Missing matching credential record (None branch) fails closed.
    let err_missing = webauthn::persist_passkey_counter_update(
        &state,
        conn.conn(),
        Vec::new(),
        "deadbeef",
        1_000,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err_missing.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err_missing.code, "webauthn_error");

    // 2. Corrupt stored Passkey JSON fails closed.
    let corrupt_rec = accounts::WebauthnCredentialRecord {
        id: "id-corrupt".to_string(),
        user_id: 1,
        credential_id: "cafebabe".to_string(),
        label: "Corrupt Key".to_string(),
        passkey_json: "{invalid-json".to_string(),
        rp_id: "localhost".to_string(),
        created_at: 1_000,
        last_used_at: None,
    };
    let err_corrupt = webauthn::persist_passkey_counter_update(
        &state,
        conn.conn(),
        vec![corrupt_rec],
        "cafebabe",
        1_001,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err_corrupt.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err_corrupt.code, "webauthn_error");

    let after = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after - before, 2);
}

#[tokio::test]
async fn mfa_remember_device_skips_mfa_and_revokes_on_logout_all() {
    let state = test_state(Some("tok-mfa-rem"));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-mfa-rem").await;

    // Enroll and confirm TOTP MFA
    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/enroll",
            Some(&cookie),
            Some(&csrf),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (_, j) = cookie_and_json(res).await;
    let raw_secret = accounts::base32_decode(j["data"]["secret_base32"].as_str().unwrap()).unwrap();
    let otp = accounts::totp_code_at_ms(&raw_secret, now_ms() - 30_000);

    let res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/account/mfa/confirm",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "code": otp })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 1. TOTP login with remember_mfa: true issues mcp_studio_mfa_remember cookie (24h, HttpOnly)
    let otp2 = accounts::totp_code_at_ms(&raw_secret, now_ms());
    let login_res = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "username": "operator",
                "password": "strong-password",
                "otp": otp2,
                "remember_mfa": true
            })),
        ))
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let set_cookies: Vec<String> = login_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let rem_hdr = set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{MFA_REMEMBER_COOKIE}=")))
        .expect("expected mcp_studio_mfa_remember Set-Cookie header");
    assert!(rem_hdr.contains("HttpOnly"));
    assert!(rem_hdr.contains("SameSite=Lax"));
    assert!(rem_hdr.contains("Max-Age=86400"));
    let rem_cookie_pair = rem_hdr.split(';').next().unwrap().to_string();
    let sess_hdr = set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE}=")))
        .unwrap();
    let sess_cookie_pair = sess_hdr.split(';').next().unwrap().to_string();
    let (_, login_j) = cookie_and_json(login_res).await;
    let new_csrf = login_j["data"]["csrf_token"].as_str().unwrap().to_string();

    // 2. Password-only login with bogus remember cookie still fails with 401 mfa_required
    let mut bad_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, format!("{MFA_REMEMBER_COOKIE}=invalid"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "operator",
                "password": "strong-password"
            })
            .to_string(),
        ))
        .unwrap();
    bad_req.extensions_mut().insert(RequestHttps(false));
    bad_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:41001".parse::<SocketAddr>().unwrap(),
    ));
    let bad_res = app.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_res.status(), StatusCode::UNAUTHORIZED);

    // 3. Password-only login with valid remember cookie skips MFA and succeeds
    let mut ok_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, &rem_cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "operator",
                "password": "strong-password"
            })
            .to_string(),
        ))
        .unwrap();
    ok_req.extensions_mut().insert(RequestHttps(false));
    ok_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:41002".parse::<SocketAddr>().unwrap(),
    ));
    let ok_res = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);

    // 4. logout-all clears the cookie and revokes all trusted devices in DB
    let mut lo_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout-all")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, &sess_cookie_pair)
        .header("x-csrf-token", &new_csrf)
        .body(Body::empty())
        .unwrap();
    lo_req.extensions_mut().insert(RequestHttps(false));
    let lo_res = app.clone().oneshot(lo_req).await.unwrap();
    assert_eq!(lo_res.status(), StatusCode::NO_CONTENT);
    let cleared: Vec<String> = lo_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        cleared
            .iter()
            .any(|c| c.starts_with(&format!("{MFA_REMEMBER_COOKIE}=")) && c.contains("Max-Age=0"))
    );

    // 5. Reusing the revoked remember cookie now requires MFA again
    let mut after_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, &rem_cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "operator",
                "password": "strong-password"
            })
            .to_string(),
        ))
        .unwrap();
    after_req.extensions_mut().insert(RequestHttps(false));
    after_req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:41003".parse::<SocketAddr>().unwrap(),
    ));
    let after_res = app.oneshot(after_req).await.unwrap();
    assert_eq!(after_res.status(), StatusCode::UNAUTHORIZED);
    let (_, after_j) = cookie_and_json(after_res).await;
    assert_eq!(after_j["error"]["code"], "mfa_required");
}

#[tokio::test]
async fn t45_6_system_updates_api_cache_csrf_diff_and_rate_limit() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    let hit_count = Arc::new(AtomicUsize::new(0));
    let force_429 = Arc::new(AtomicBool::new(false));
    let include_v001 = Arc::new(AtomicBool::new(false));
    let hit_clone = Arc::clone(&hit_count);
    let rl_clone = Arc::clone(&force_429);
    let v001_clone = Arc::clone(&include_v001);

    let asset_name = mcp_studio_core::versioning::current_platform_asset()
        .map(|a| a.asset_name.to_string())
        .unwrap_or_else(|_| "mcp-studio-linux-amd64.tar.gz".to_string());
    let asset_clone = asset_name.clone();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            hit_clone.fetch_add(1, Ordering::SeqCst);
            let text = String::from_utf8_lossy(&buf[..n]);
            let first = text.lines().next().unwrap_or_default();
            let path = first.split_whitespace().nth(1).unwrap_or("");

            let (status, reason, extra_hdr, body) = if rl_clone.load(Ordering::SeqCst) {
                (
                    429,
                    "Too Many Requests",
                    "Retry-After: 45\r\n",
                    json!({ "message": "API rate limit exceeded" }).to_string(),
                )
            } else {
                let mut raw_releases = vec![
                    json!({
                        "tag_name": "v0.3.0",
                        "name": "MCP Studio v0.3.0",
                        "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Release 0.3.0.",
                        "prerelease": false,
                        "draft": false,
                        "published_at": "2026-12-20T00:00:00Z",
                        "html_url": "",
                        "assets": [
                            {
                                "name": asset_clone,
                                "size": 2048,
                                "browser_download_url": "",
                                "content_type": "application/gzip"
                            },
                            {
                                "name": "other-platform.bin",
                                "size": 512,
                                "browser_download_url": "",
                                "content_type": "application/octet-stream"
                            }
                        ]
                    }),
                    json!({
                        "tag_name": "v0.2.8",
                        "name": "MCP Studio v0.2.8",
                        "body": "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Split session roles.\n## Schema Impact\n- v1-clean-8 -> v1-clean-9",
                        "prerelease": false,
                        "draft": false,
                        "published_at": "2026-12-15T00:00:00Z",
                        "html_url": "",
                        "assets": []
                    }),
                    json!({
                        "tag_name": "v0.3.1-pre",
                        "name": "MCP Studio v0.3.1-pre",
                        "body": "<!-- mcp-studio-update: safe -->",
                        "prerelease": true,
                        "draft": false,
                        "published_at": "2026-12-22T00:00:00Z",
                        "html_url": "",
                        "assets": []
                    }),
                    json!({
                        "tag_name": "v0.4.0-draft",
                        "name": "Draft",
                        "body": "",
                        "prerelease": false,
                        "draft": true,
                        "published_at": "2026-12-25T00:00:00Z",
                        "html_url": "",
                        "assets": []
                    }),
                ];
                if v001_clone.load(Ordering::SeqCst) {
                    raw_releases.push(json!({
                        "tag_name": "v0.0.1",
                        "body": "<!-- mcp-studio-update: safe -->",
                        "prerelease": false,
                        "draft": false,
                        "published_at": "2026-11-01T00:00:00Z",
                        "html_url": "",
                        "assets": []
                    }));
                }
                let raw_index = json!({
                    "schema_version": 1,
                    "generated_at": "2026-12-27T16:00:00Z",
                    "repo": "five-zombie/mcp-stio",
                    "releases": raw_releases,
                })
                .to_string();
                match path {
                    "/five-zombie/mcp-stio/release-index/releases.json" => {
                        (200, "OK", "", raw_index)
                    }
                    "/repos/five-zombie/mcp-stio/releases/latest" => (
                        200,
                        "OK",
                        "",
                        json!({
                            "tag_name": "v0.3.0",
                            "name": "MCP Studio v0.3.0",
                            "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Release 0.3.0.",
                            "prerelease": false,
                            "draft": false,
                            "published_at": "2026-12-20T00:00:00Z",
                            "html_url": "",
                            "assets": [{
                                "name": asset_clone,
                                "size": 2048,
                                "browser_download_url": "",
                                "content_type": "application/gzip"
                            }]
                        })
                        .to_string(),
                    ),
                    "/repos/five-zombie/mcp-stio/releases?per_page=100&page=1"
                    | "/repos/five-zombie/mcp-stio/releases?per_page=10&page=1" => (
                        200,
                        "OK",
                        "",
                        json!([
                            {
                                "tag_name": "v0.3.0",
                                "name": "MCP Studio v0.3.0",
                                "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Release 0.3.0.",
                                "prerelease": false,
                                "draft": false,
                                "published_at": "2026-12-20T00:00:00Z",
                                "html_url": "",
                                "assets": [
                                    {
                                        "name": asset_clone,
                                        "size": 2048,
                                        "browser_download_url": "",
                                        "content_type": "application/gzip"
                                    },
                                    {
                                        "name": "other-platform.bin",
                                        "size": 512,
                                        "browser_download_url": "",
                                        "content_type": "application/octet-stream"
                                    }
                                ]
                            },
                            {
                                "tag_name": "v0.2.8",
                                "name": "MCP Studio v0.2.8",
                                "body": "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Split session roles.\n## Schema Impact\n- v1-clean-8 -> v1-clean-9",
                                "prerelease": false,
                                "draft": false,
                                "published_at": "2026-12-15T00:00:00Z",
                                "html_url": "",
                                "assets": []
                            },
                            {
                                "tag_name": "v0.3.1-pre",
                                "name": "MCP Studio v0.3.1-pre",
                                "body": "<!-- mcp-studio-update: safe -->",
                                "prerelease": true,
                                "draft": false,
                                "published_at": "2026-12-22T00:00:00Z",
                                "html_url": "",
                                "assets": []
                            },
                            {
                                "tag_name": "v0.4.0-draft",
                                "name": "Draft",
                                "body": "",
                                "prerelease": false,
                                "draft": true,
                                "published_at": "2026-12-25T00:00:00Z",
                                "html_url": "",
                                "assets": []
                            }
                        ])
                        .to_string(),
                    ),
                    "/repos/five-zombie/mcp-stio/releases/tags/v0.0.1" => (
                        200,
                        "OK",
                        "",
                        json!({
                            "tag_name": "v0.0.1",
                            "body": "<!-- mcp-studio-update: safe -->",
                            "prerelease": false,
                            "draft": false,
                            "published_at": "2026-11-01T00:00:00Z"
                        })
                        .to_string(),
                    ),
                    "/repos/five-zombie/mcp-stio/compare/v0.1.0...v0.3.0" => (
                        200,
                        "OK",
                        "",
                        json!({
                            "status": "ahead",
                            "ahead_by": 2,
                            "behind_by": 0,
                            "total_commits": 4,
                            "html_url": "",
                            "commits": [{
                                "sha": "abcdef1234567890",
                                "html_url": "",
                                "commit": {
                                    "message": "feat(db): split session roles\n\nDetails",
                                    "author": { "name": "dev", "date": "2026-12-15T00:00:00Z" }
                                }
                            }],
                            "files": [{
                                "filename": "crates/storage/src/db.rs",
                                "status": "modified",
                                "additions": 12,
                                "deletions": 2,
                                "changes": 14
                            }]
                        })
                        .to_string(),
                    ),
                    _ => (
                        404,
                        "Not Found",
                        "",
                        json!({ "message": "not found" }).to_string(),
                    ),
                }
            };

            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mock_base = format!("http://{addr}");
    let dev_policy = mcp_studio_core::proxy::SsrfPolicy {
        allow_private_dev: true,
    };
    let state = test_state(Some("tok-t45-6"));
    *mcp_studio_core::lock(&state.control.updater_test_endpoint) = Some((mock_base, dev_policy));
    let app = router(state.clone());
    let (cookie, csrf) = setup_operator(&app, "tok-t45-6").await;

    // 1. Auth required on info and all updates routes.
    for path in [
        "/api/v1/system/info",
        "/api/v1/system/updates/status",
        "/api/v1/system/updates/releases",
        "/api/v1/system/updates/diff?to=v0.3.0",
    ] {
        let r = app
            .clone()
            .oneshot(req(Method::GET, path, None, None, None))
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 on {path}"
        );
    }
    let no_csrf = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/updates/check",
            Some(&cookie),
            None,
            Some(json!({ "include_prerelease": false })),
        ))
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 2. /system/info returns schema info and unchecked cache summary with 0 HTTP hits.
    let info_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/info",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(info_r.status(), StatusCode::OK);
    let (_, info_j) = cookie_and_json(info_r).await;
    assert_eq!(
        info_j["data"]["schema_epoch"],
        mcp_studio_storage::db::SCHEMA_EPOCH
    );
    let expected_max = mcp_studio_storage::db::MIGRATIONS
        .last()
        .map_or(0, |m| m.version);
    assert_eq!(info_j["data"]["schema_version"], expected_max);
    assert_eq!(info_j["data"]["max_schema_version"], expected_max);
    assert_eq!(
        info_j["data"]["release_repo"],
        mcp_studio_core::versioning::DEFAULT_RELEASE_REPO
    );
    assert_eq!(info_j["data"]["update_status"]["checked"], false);
    assert_eq!(hit_count.load(Ordering::SeqCst), 0);

    // 3. GET /updates/status populates cache; repeat call hits cache (no extra HTTP requests).
    let st_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/status",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(st_r.status(), StatusCode::OK);
    let (_, st_j) = cookie_and_json(st_r).await;
    assert_eq!(st_j["data"]["has_update"], true);
    assert_eq!(st_j["data"]["latest_tag"], "v0.3.0");
    assert_eq!(st_j["data"]["releases_behind"], 2);
    assert_eq!(st_j["data"]["effective_tier"], "minor-breaking");
    assert_eq!(st_j["data"]["stale"], false);
    assert_eq!(st_j["data"]["rate_limited"], false);
    assert!(
        st_j["data"]["migration_notes"]
            .as_str()
            .unwrap()
            .contains("Split session roles.")
    );
    let hits_after_status = hit_count.load(Ordering::SeqCst);
    assert_eq!(hits_after_status, 1);

    let st_cached_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/status",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(st_cached_r.status(), StatusCode::OK);
    assert_eq!(hit_count.load(Ordering::SeqCst), hits_after_status);

    // /system/info now reflects cached update status without hitting GitHub.
    let info2_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/info",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    let (_, info2_j) = cookie_and_json(info2_r).await;
    assert_eq!(info2_j["data"]["update_status"]["checked"], true);
    assert_eq!(info2_j["data"]["update_status"]["has_update"], true);
    assert_eq!(
        info2_j["data"]["update_status"]["effective_tier"],
        "minor-breaking"
    );
    assert_eq!(hit_count.load(Ordering::SeqCst), hits_after_status);

    // 4. POST /updates/check forces refresh once then enforces 30s cooldown (429).
    let chk1 = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/updates/check",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "include_prerelease": false })),
        ))
        .await
        .unwrap();
    assert_eq!(chk1.status(), StatusCode::OK);
    assert!(hit_count.load(Ordering::SeqCst) > hits_after_status);

    let chk2 = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/system/updates/check",
            Some(&cookie),
            Some(&csrf),
            Some(json!({ "include_prerelease": false })),
        ))
        .await
        .unwrap();
    assert_eq!(chk2.status(), StatusCode::TOO_MANY_REQUESTS);
    let (_, chk2_j) = cookie_and_json(chk2).await;
    assert_eq!(chk2_j["error"]["code"], "cooldown_active");

    // 5. GET /updates/releases validates pagination and filters drafts/prereleases/assets.
    for bad in [
        "/api/v1/system/updates/releases?limit=0",
        "/api/v1/system/updates/releases?limit=101",
        "/api/v1/system/updates/releases?page=0",
        "/api/v1/system/updates/releases?pre=maybe",
    ] {
        let br = app
            .clone()
            .oneshot(req(Method::GET, bad, Some(&cookie), None, None))
            .await
            .unwrap();
        assert_eq!(
            br.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 on {bad}"
        );
    }

    let hits_before_releases = hit_count.load(Ordering::SeqCst);
    let rel_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/releases?limit=10&page=1",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(rel_r.status(), StatusCode::OK);
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        hits_before_releases,
        "releases page 1 must reuse cached scan list with zero extra HTTP hits"
    );
    let (_, rel_j) = cookie_and_json(rel_r).await;
    assert_eq!(rel_j["data"]["has_more"], false);
    let items = rel_j["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["tag_name"], "v0.3.0");
    assert_eq!(items[0]["is_newer"], true);
    assert_eq!(items[0]["assets"].as_array().unwrap().len(), 1);
    assert_eq!(items[0]["assets"][0]["name"], asset_name);

    let rel_pre_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/releases?pre=true&limit=10&page=1",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    let (_, rel_pre_j) = cookie_and_json(rel_pre_r).await;
    assert_eq!(rel_pre_j["data"]["items"].as_array().unwrap().len(), 3);

    // 6. GET /updates/diff returns merged notes, commits, files, and downgrade warning.
    let diff_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/diff?to=0.3.0&files=true",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(diff_r.status(), StatusCode::OK);
    let (_, diff_j) = cookie_and_json(diff_r).await;
    assert_eq!(diff_j["data"]["direction"], "upgrade");
    assert_eq!(diff_j["data"]["effective_tier"], "minor-breaking");
    assert_eq!(diff_j["data"]["total_commits"], 4);
    assert_eq!(diff_j["data"]["commits"].as_array().unwrap().len(), 1);
    assert_eq!(diff_j["data"]["files"].as_array().unwrap().len(), 1);
    assert_eq!(
        diff_j["data"]["files"][0]["filename"],
        "crates/storage/src/db.rs"
    );
    assert_eq!(diff_j["data"]["schema_impacts"][0]["tag_name"], "v0.2.8");

    include_v001.store(true, Ordering::SeqCst);
    let down_r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/diff?to=v0.0.1",
            Some(&cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(down_r.status(), StatusCode::OK);
    let (_, down_j) = cookie_and_json(down_r).await;
    assert_eq!(down_j["data"]["direction"], "downgrade");
    assert_eq!(down_j["data"]["schema_downgrade_risk"], true);
    assert!(
        down_j["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "schema_downgrade_risk")
    );
    assert!(
        down_j["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "dev_build_skip_compare")
    );

    // 7. Rate-limit fallback on fresh state surfaces rate_limited=true + stale=true.
    force_429.store(true, Ordering::SeqCst);
    let rl_state = test_state(Some("tok-t45-6-rl"));
    *mcp_studio_core::lock(&rl_state.control.updater_test_endpoint) =
        Some((format!("http://{addr}"), dev_policy));
    let rl_app = router(rl_state);
    let (rl_cookie, _) = setup_operator(&rl_app, "tok-t45-6-rl").await;
    let rl_st = rl_app
        .oneshot(req(
            Method::GET,
            "/api/v1/system/updates/status",
            Some(&rl_cookie),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(rl_st.status(), StatusCode::OK);
    let (_, rl_j) = cookie_and_json(rl_st).await;
    assert_eq!(rl_j["data"]["rate_limited"], true);
    assert_eq!(rl_j["data"]["stale"], true);
    assert_eq!(rl_j["data"]["rate_limit"]["retry_after_secs"], 45);
}

#[tokio::test]
async fn t45_7_dashboard_updates_assets_served_and_csp_safe() {
    let state = test_state(None);
    let app = router(state);

    let html_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html = String::from_utf8(
        html_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for needle in [
        r#"id="sidebar-version-btn""#,
        r#"id="sidebar-version-label""#,
        r#"id="sidebar-update-badge""#,
        r#"id="nav-settings-update-dot""#,
        r#"data-settings-tab="updates""#,
        r#"id="settings-tab-updates""#,
        r#"id="upd-btn-check""#,
        r#"id="upd-toggle-pre""#,
        r#"id="upd-page-size""#,
        r#"id="upd-breaking-card""#,
        r#"id="upd-releases-tbody""#,
        r#"id="upd-diff-card""#,
        r#"id="upd-diff-form""#,
        r#"id="upd-cmd-update""#,
        r#"id="settings-schema""#,
        r#"id="btn-instance-open-updates""#,
        r#"/assets/js/updates.js""#,
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }

    let js_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/js/updates.js")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_res.status(), StatusCode::OK);
    assert_eq!(
        js_res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    let js = String::from_utf8(
        js_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "localStorage",
        "sessionStorage",
        "eval(",
        "new Function",
        "http://",
        "https://",
        ".style.",
        "catch {}",
        "catch{}",
    ] {
        assert!(
            !js.contains(banned),
            "updates.js contains banned CSP token {banned}"
        );
    }
    for needle in [
        "/api/v1/system/info",
        "/api/v1/system/updates/status",
        "/api/v1/system/updates/check",
        "/api/v1/system/updates/releases",
        "/api/v1/system/updates/diff",
        "refreshSystemInfoForUpdates",
        "loadUpdatesTab",
        "openUpdatesSettingsTab",
        "bindUpdates",
    ] {
        assert!(js.contains(needle), "updates.js missing {needle}");
    }

    for (uri, needles) in [
        (
            "/assets/js/core.js",
            vec!["refreshSystemInfoForUpdates", "#settings/updates"],
        ),
        (
            "/assets/js/bindings.js",
            vec!["loadUpdatesTab", "bindUpdates", r#""updates""#],
        ),
        (
            "/assets/js/docs-en.js",
            vec!["versioning-and-self-update", "mcp-studio update --diff-to"],
        ),
        (
            "/assets/js/docs-id.js",
            vec!["versioning-and-self-update", "mcp-studio update --diff-to"],
        ),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        for needle in needles {
            assert!(body.contains(needle), "asset {uri} missing {needle}");
        }
    }
}
