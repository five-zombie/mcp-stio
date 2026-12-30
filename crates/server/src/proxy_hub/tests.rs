use super::*;
use axum::routing::post;
use mcp_studio_storage::db::Db;
use mcp_studio_storage::proxy_hub::{NewProxyInstance, ProxyAuthMethod, ProxyInstancePatch};
use mcp_studio_storage::secrets::{KeySource, MasterKey};
use std::sync::Arc;

const LOOPBACK: &str = "127.0.0.1";

fn local_url(port: u16, path: &str) -> String {
    format!("http://{LOOPBACK}:{port}{path}")
}

fn test_state() -> SharedState {
    let mut nonce = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
    let db_path = std::env::temp_dir().join(format!(
        "mcp-studio-proxy-hub-test-{}.db",
        hex::encode(nonce)
    ));
    let db = Db::open(&db_path).unwrap();
    let backups = std::env::temp_dir().join("mcp-studio-proxy-hub-test-backups");
    let _ = std::fs::create_dir_all(&backups);
    mcp_studio_storage::db::migrate(&db, &db_path, &backups, 0).unwrap();
    let mk = MasterKey {
        key: [0x55u8; 32].into(),
        version: 1,
        source: KeySource::Env,
        path: None,
    };
    let pepper = mcp_studio_storage::auth::derive_pepper(&mk.key[..]);
    let rt = crate::tools::ToolRuntime::new_with_options(db, 5000, pepper, mk, vec![]);
    let cfg = crate::config::Config::default();
    let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    crate::http::build_state(
        &cfg,
        &std::env::temp_dir().to_string_lossy(),
        rt,
        None,
        logger,
    )
}

async fn spawn_mock_serena() -> (u16, oneshot::Sender<()>) {
    let app = Router::new().route(
        "/mcp",
        post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            let auth_seen = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let custom_seen = headers
                .get("x-serena-secret")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let method = body
                .get("method")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
            let id = body.get("id").cloned().unwrap_or(json!(1));
            let result = match method {
                "initialize" => json!({
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": "serena-mock", "version": "1.2.3" },
                    "capabilities": { "tools": {} }
                }),
                "tools/list" => json!({
                    "tools": [{ "name": "find_symbol", "description": "Serena symbol search" }],
                    "echo_auth": auth_seen,
                    "echo_secret": custom_seen,
                }),
                _ => json!({ "echo_auth": auth_seen, "echo_secret": custom_seen }),
            };
            Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
        }),
    );
    let listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await;
    });
    (port, tx)
}

#[tokio::test]
async fn transparent_forward_passthrough_and_edge_bearer_stripping() {
    let state = test_state();
    let (mock_port, _mock_stop) = spawn_mock_serena().await;
    let now = 1_700_000_000_000i64;

    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("serena-local".into()),
                title: "Serena Local".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:{mock_port}"),
                transport: "streamable".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        repo::put_secret_header(
            db.conn(),
            &state.runtime.master_key.key,
            state.runtime.master_key.version,
            &px.id,
            "X-Serena-Secret",
            "super-secret-value",
            now,
        )
        .unwrap();
        px
    };

    // 1. Test Target probe assumes /mcp when target_url is only host:port, and supports custom path overrides
    let probe = test_target(&state, &px.id, None).await.unwrap();
    assert!(probe.reachable, "probe failed: {}", probe.detail);
    assert_eq!(probe.tested_path, "/mcp");

    let probe_miss = test_target(&state, &px.id, Some("/missing-mcp"))
        .await
        .unwrap();
    assert!(!probe_miss.reachable);
    assert_eq!(probe_miss.tested_path, "/missing-mcp");

    // 2. Start standalone proxy listener
    let started = state
        .control
        .proxy_hub
        .start(&state, &px.id, true, now)
        .await
        .unwrap();
    let proxy_url = local_url(started.actual_port, "/mcp");

    // 3. Default passthrough: forwards client Authorization AND injects AEAD X-Serena-Secret
    //    without altering tool name (`find_symbol`, NOT namespaced).
    let url_clone = proxy_url.clone();
    let resp_pass: Value = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
                .unwrap();
        let r = ureq::post(&url_clone)
            .set("authorization", "Bearer client-passthrough-tok")
            .set("content-type", "application/json")
            .send_string(&payload)
            .unwrap();
        serde_json::from_str(&r.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        resp_pass["result"]["tools"][0]["name"].as_str(),
        Some("find_symbol")
    );
    assert_eq!(
        resp_pass["result"]["echo_auth"].as_str(),
        Some("Bearer client-passthrough-tok")
    );
    assert_eq!(
        resp_pass["result"]["echo_secret"].as_str(),
        Some("super-secret-value")
    );

    // 4. Switch to Edge Bearer auth: missing token → 401; valid mcs_* token → 200 &
    //    client Authorization is STRIPPED before reaching Serena.
    let tok = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::set_auth_methods(
            db.conn(),
            &px.id,
            &[ProxyAuthMethod {
                method: "bearer".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now,
            }],
            now,
        )
        .unwrap();
        repo::create_token(db.conn(), &px.id, None, now, &state.runtime.token_pepper).unwrap()
    };

    let url_unauth = proxy_url.clone();
    let unauth_status = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
                .unwrap();
        match ureq::post(&url_unauth)
            .set("content-type", "application/json")
            .send_string(&payload)
        {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(e) => panic!("unexpected transport error: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(unauth_status, 401);

    let url_auth = proxy_url.clone();
    let bearer_plain = tok.plaintext.clone();
    let resp_edge: Value = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }))
                .unwrap();
        let r = ureq::post(&url_auth)
            .set("authorization", &format!("Bearer {bearer_plain}"))
            .set("content-type", "application/json")
            .send_string(&payload)
            .unwrap();
        serde_json::from_str(&r.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert!(
        resp_edge["result"]["echo_auth"].is_null(),
        "client Authorization must be stripped when Edge Auth is active"
    );
    assert_eq!(
        resp_edge["result"]["echo_secret"].as_str(),
        Some("super-secret-value")
    );

    assert!(state.control.proxy_hub.stop(&state, &px.id, now + 1));
}

#[test]
fn ssrf_blocks_metadata_even_with_allow_localhost_and_tunnel_guard() {
    let state = test_state();
    let now = 1_700_000_000_000i64;

    // Metadata IP is always blocked even when allow_localhost_target = true.
    let metadata_host = ["169", "254", "169", "254"].join(".");
    let blocked = forward_blocking(
        "GET".into(),
        format!("http://{metadata_host}/latest/meta-data/"),
        SsrfPolicy {
            allow_private_dev: true,
        },
        Duration::from_secs(2),
        vec![],
        vec![],
    );
    assert!(blocked.is_err());
    assert_eq!(blocked.err().unwrap().code, "ssrf_blocked");

    // Tunnel guard rejects passthrough unless confirm_target_handles_auth = true.
    let tunnel_host = ["serena", "example", "test"].join(".");
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("tun-guard".into()),
                title: "Tunnel Guard".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: local_url(9999, "/mcp"),
                transport: "streamable".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        repo::upsert_tunnel(db.conn(), &px.id, "external", Some(&tunnel_host), None, now).unwrap();
        px
    };

    let err = state
        .control
        .proxy_hub
        .start_tunnel(&state, &px.id, now)
        .unwrap_err();
    assert_eq!(err.code, "public_requires_auth_or_confirm");

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::update_proxy(
            db.conn(),
            &px.id,
            &ProxyInstancePatch {
                confirm_target_handles_auth: Some(true),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    }
    let ok = state
        .control
        .proxy_hub
        .start_tunnel(&state, &px.id, now)
        .unwrap();
    assert_eq!(ok.runtime_status, "running");
    assert!(state.control.proxy_hub.stop_tunnel(&state, &px.id, now + 1));
}

#[test]
fn verify_tunnel_external_dns_pending_persists_valid_runtime_status() {
    let state = test_state();
    let now = 1_700_000_000_000i64;
    // RFC 2606 `.invalid` domain guarantees unresolved DNS without network flakiness.
    let tunnel_host = ["unresolved", "proxy", "invalid"].join(".");

    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("ext-verify-pending".into()),
                title: "External Verify Pending".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: local_url(9999, "/mcp"),
                transport: "streamable".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        repo::upsert_tunnel(db.conn(), &px.id, "external", Some(&tunnel_host), None, now).unwrap();
        px
    };

    let verified = state
        .control
        .proxy_hub
        .verify_tunnel(&state, &px.id, now + 10)
        .unwrap();
    assert_eq!(verified.dns_status, "pending");
    assert!(verified.resolved_ips.is_empty());
    assert_eq!(verified.reachable, Some(false));
    assert_eq!(verified.health_status, "dns_pending");
    assert_eq!(verified.health_detail, "DNS has not resolved yet");
    assert_eq!(
        verified.public_url.as_deref(),
        Some(format!("https://{tunnel_host}").as_str())
    );

    let persisted = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_tunnel(db.conn(), &px.id).unwrap().unwrap()
    };
    assert_eq!(persisted.runtime_status, "starting");
    assert_eq!(persisted.dns_status, "pending");
    assert_eq!(
        persisted.last_error.as_deref(),
        Some("DNS has not resolved yet")
    );
    assert_eq!(persisted.updated_at, now + 10);
}

#[tokio::test]
async fn multi_instance_parallel_sse_and_applies_to_context_routing() {
    let state = test_state();
    let (mock_port, _mock_stop) = spawn_mock_serena().await;

    // Spawn a second mock MCP endpoint serving SSE (text/event-stream)
    let sse_app = Router::new().route(
        "/sse",
        axum::routing::get(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                "event: endpoint\ndata: /messages?session_id=sse-123\n\n",
            )
        }),
    );
    let sse_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
    let sse_port = sse_listener.local_addr().unwrap().port();
    let (sse_tx, sse_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(sse_listener, sse_app)
            .with_graceful_shutdown(async move {
                let _ = sse_rx.await;
            })
            .await;
    });

    let now = 1_700_000_010_000i64;
    let (px_a, px_b, tok_b) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let a = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("serena-a".into()),
                title: "Serena A".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: local_url(mock_port, "/mcp"),
                transport: "streamable".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        // Context-aware auth: passthrough locally, bearer on public tunnel requests
        repo::set_auth_methods(
            db.conn(),
            &a.id,
            &[
                ProxyAuthMethod {
                    method: "passthrough".into(),
                    applies_to: "local_only".into(),
                    enabled: true,
                    updated_at: now,
                },
                ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "public_only".into(),
                    enabled: true,
                    updated_at: now,
                },
            ],
            now,
        )
        .unwrap();
        let tok =
            repo::create_token(db.conn(), &a.id, None, now, &state.runtime.token_pepper).unwrap();

        let b = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("tessel-sse".into()),
                title: "Tessel SSE".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:{sse_port}"),
                transport: "sse".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        (a, b, tok)
    };

    // Start both independent proxies concurrently on separate ports
    let st_a = state
        .control
        .proxy_hub
        .start(&state, &px_a.id, true, now)
        .await
        .unwrap();
    let st_b = state
        .control
        .proxy_hub
        .start(&state, &px_b.id, true, now)
        .await
        .unwrap();
    assert_ne!(st_a.actual_port, st_b.actual_port);
    assert_eq!(state.control.proxy_hub.list_active().len(), 2);

    // Local request to Proxy A uses passthrough (no edge token required)
    let url_a = local_url(st_a.actual_port, "/mcp");
    let url_a_local = url_a.clone();
    let local_resp: Value = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
                .unwrap();
        let r = ureq::post(&url_a_local)
            .set("authorization", "Bearer upstream-native-token")
            .set("content-type", "application/json")
            .send_string(&payload)
            .unwrap();
        serde_json::from_str(&r.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        local_resp["result"]["echo_auth"].as_str(),
        Some("Bearer upstream-native-token")
    );

    // Public request (X-Forwarded-Host non-loopback) requires Edge Bearer token & strips it
    let url_a_pub_unauth = url_a.clone();
    let pub_unauth = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
                .unwrap();
        match ureq::post(&url_a_pub_unauth)
            .set("x-forwarded-host", "serena.public.test")
            .set("content-type", "application/json")
            .send_string(&payload)
        {
            Err(ureq::Error::Status(code, _)) => code,
            other => panic!("expected 401 on public_only bearer, got {other:?}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(pub_unauth, 401);

    let url_a_pub_auth = url_a.clone();
    let plain_tok = tok_b.plaintext.clone();
    let pub_resp: Value = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
                .unwrap();
        let r = ureq::post(&url_a_pub_auth)
            .set("x-forwarded-host", "serena.public.test")
            .set("authorization", &format!("Bearer {plain_tok}"))
            .set("content-type", "application/json")
            .send_string(&payload)
            .unwrap();
        serde_json::from_str(&r.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert!(pub_resp["result"]["echo_auth"].is_null());

    // Verify trace inspector recorded requests with masked Authorization
    let traces = state.control.request_traces.recent(&trace_key(&px_a.id));
    assert!(traces.len() >= 3);
    let auth_hdr = traces[0]
        .request_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str());
    assert_eq!(auth_hdr, Some("Bearer [REDACTED]"));

    // SSE streaming pass-through on Proxy B
    let url_b = local_url(st_b.actual_port, "/sse");
    let sse_body = tokio::task::spawn_blocking(move || {
        ureq::get(&url_b).call().unwrap().into_string().unwrap()
    })
    .await
    .unwrap();
    assert!(sse_body.contains("event: endpoint"));
    assert!(sse_body.contains("/messages?session_id=sse-123"));

    state.control.proxy_hub.stop_all(&state, now + 1);
    let _ = sse_tx.send(());
}

#[tokio::test]
async fn f26_proxy_oauth_routes_enforce_cors_and_options_preflight() {
    let state = test_state();
    let now = 1_700_000_020_000i64;
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("f26-cors-px".into()),
                title: "F26 CORS Proxy".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:19998"),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        let cors_json = json!({
            "mode": "custom",
            "allowed_origins": ["https://inspector.example"]
        })
        .to_string();
        repo::update_proxy(
            db.conn(),
            &px.id,
            &mcp_studio_storage::proxy_hub::ProxyInstancePatch {
                cors_json: Some(cors_json),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        repo::set_auth_methods(
            db.conn(),
            &px.id,
            &[mcp_studio_storage::proxy_hub::ProxyAuthMethod {
                method: "oauth".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now,
            }],
            now,
        )
        .unwrap();
        px
    };

    let started = state
        .control
        .proxy_hub
        .start(&state, &px.id, true, now)
        .await
        .unwrap();
    let port = started.actual_port;

    // 1. OPTIONS preflight for allowed vs foreign origin on OAuth discovery & DCR routes
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/oauth/register",
        "/oauth/token",
    ] {
        let url_ok = local_url(port, path);
        let (status_ok, acao_ok) = tokio::task::spawn_blocking(move || {
            let r = ureq::request("OPTIONS", &url_ok)
                .set("origin", "https://inspector.example")
                .call()
                .unwrap();
            (
                r.status(),
                r.header("access-control-allow-origin").map(str::to_string),
            )
        })
        .await
        .unwrap();
        assert_eq!(status_ok, 204, "path={path}");
        assert_eq!(acao_ok.as_deref(), Some("https://inspector.example"));

        let url_bad = local_url(port, path);
        let status_bad = tokio::task::spawn_blocking(move || {
            match ureq::request("OPTIONS", &url_bad)
                .set("origin", "https://evil.example")
                .call()
            {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(code, _)) => code,
                Err(e) => panic!("unexpected error: {e}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(status_bad, 403, "path={path}");
    }

    // 2. GET /.well-known/oauth-authorization-server returns 200 with CORS header
    let url_as = local_url(port, "/.well-known/oauth-authorization-server");
    let (status_as, acao_as, body_as) = tokio::task::spawn_blocking(move || {
        let r = ureq::get(&url_as)
            .set("origin", "https://inspector.example")
            .call()
            .unwrap();
        let status = r.status();
        let acao = r.header("access-control-allow-origin").map(str::to_string);
        let body: Value = serde_json::from_str(&r.into_string().unwrap()).unwrap();
        (status, acao, body)
    })
    .await
    .unwrap();
    assert_eq!(status_as, 200);
    assert_eq!(acao_as.as_deref(), Some("https://inspector.example"));
    assert!(body_as["registration_endpoint"].as_str().is_some());

    state.control.proxy_hub.stop_all(&state, now + 1);
}

#[tokio::test]
async fn f28_proxy_edge_oauth_single_session_24h_ttl_5h_refresh_and_rollover() {
    use sha2::{Digest, Sha256};

    fn b64url_nopad(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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

    let state = test_state();
    let (mock_port, _mock_stop) = spawn_mock_serena().await;
    let now = now_ms();

    let (px, uid) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let uid = mcp_studio_storage::accounts::create_user(
            db.conn(),
            "f28_px_user",
            "F28 Proxy User",
            "hash",
            now,
        )
        .unwrap()
        .id;
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("f28-px-ss".into()),
                title: "F28 Proxy Single Session".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: local_url(mock_port, "/mcp"),
                transport: "streamable".into(),
                timeout_ms: 5000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        repo::set_auth_methods(
            db.conn(),
            &px.id,
            &[ProxyAuthMethod {
                method: "oauth".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now,
            }],
            now,
        )
        .unwrap();
        (px, uid)
    };

    let started = state
        .control
        .proxy_hub
        .start(&state, &px.id, true, now)
        .await
        .unwrap();
    let port = started.actual_port;
    let base = proxy_resource_base(&state, &px.id);
    let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");

    let client_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let cli = repo::create_dynamic_client(
            db.conn(),
            &mcp_studio_storage::auth::NewDynamicOAuthClient {
                workspace_id: &px.id,
                client_name: "F28 Proxy Edge Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now,
            },
        )
        .unwrap();
        mcp_studio_storage::auth::upsert_remembered_consent(
            db.conn(),
            &mcp_studio_storage::auth::UpsertRememberedConsent {
                target_kind: "proxy",
                target_id: &px.id,
                user_id: uid,
                client_id: &cli.client_id,
                redirect_uri: &cb_uri,
                resource: &base,
                scopes: &[],
                single_session: true,
                now,
            },
        )
        .unwrap();
        cli.client_id
    };

    let mint_proxy_token = |single_session: bool, verifier: &str| {
        let state = state.clone();
        let px_id = px.id.clone();
        let client_id = client_id.clone();
        let cb_uri = cb_uri.clone();
        let base = base.clone();
        let verifier = verifier.to_string();
        async move {
            let code = mcp_studio_storage::accounts::new_token();
            let challenge = b64url_nopad(&Sha256::digest(verifier.as_bytes()));
            let ts = now_ms();
            {
                let db = mcp_studio_core::lock(&state.runtime.db);
                repo::store_auth_code(
                    db.conn(),
                    &mcp_studio_storage::auth::NewAuthCode {
                        raw_code: &code,
                        workspace_id: &px_id,
                        client_id: &client_id,
                        user_id: uid,
                        redirect_uri: &cb_uri,
                        code_challenge: &challenge,
                        code_challenge_method: "S256",
                        scopes: &[],
                        resource: Some(&base),
                        single_session,
                        expires_at: ts + 600_000,
                        now: ts,
                        pepper: &state.runtime.token_pepper,
                    },
                )
                .unwrap();
            }
            let tok_url = local_url(port, "/oauth/token");
            let form_body = format!(
                "grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={client_id}"
            );
            let resp_json: Value = tokio::task::spawn_blocking(move || {
                let r = ureq::post(&tok_url)
                    .set("content-type", "application/x-www-form-urlencoded")
                    .send_string(&form_body)
                    .unwrap();
                assert_eq!(r.status(), 200);
                serde_json::from_str(&r.into_string().unwrap()).unwrap()
            })
            .await
            .unwrap();
            resp_json["access_token"].as_str().unwrap().to_string()
        }
    };

    let send_proxy_rpc = |tok: String| async move {
        let url = local_url(port, "/mcp");
        tokio::task::spawn_blocking(move || {
            let r = ureq::post(&url)
                .set("authorization", &format!("Bearer {tok}"))
                .set("content-type", "application/json")
                .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
                .unwrap();
            let st = r.status();
            let body: Value = serde_json::from_str(&r.into_string().unwrap()).unwrap();
            (st, body)
        })
        .await
        .unwrap()
    };

    // 1. Standard proxy OAuth token (single_session=false) succeeds without creating a single-session grant.
    let std_tok = mint_proxy_token(
        false,
        "f28-px-verifier-std-0123456789abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    let (st_std, body_std) = send_proxy_rpc(std_tok).await;
    assert_eq!(st_std, 200);
    assert!(body_std["result"]["echo_auth"].is_null());
    let grant_subject = format!("user:{uid}:{client_id}");
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::mcp_sessions::get_single_session_grant(
                db.conn(),
                "proxy",
                &px.id,
                &grant_subject,
            )
            .unwrap()
            .is_none()
        );
    }

    // 2. Single-session proxy OAuth token creates a 24h grant and syncs remembered consent pin.
    let ss_tok = mint_proxy_token(
        true,
        "f28-px-verifier-single-0123456789abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    let (st1, _) = send_proxy_rpc(ss_tok.clone()).await;
    assert_eq!(st1, 200);
    let ttl_24h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_TTL_MS;
    let five_h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_REFRESH_INTERVAL_MS;
    let g1 = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let g = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            db.conn(),
            "proxy",
            &px.id,
            &grant_subject,
        )
        .unwrap()
        .expect("proxy single-session grant created");
        assert_eq!(g.expires_at, g.created_at + ttl_24h);
        let rem = mcp_studio_storage::auth::find_remembered_consent(
            db.conn(),
            "proxy",
            &px.id,
            &client_id,
            &cb_uri,
            &base,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rem.pinned_session_id.as_deref(),
            Some(g.session_key.as_str())
        );
        g
    };

    // 3. Second request within <5h keeps exact session_key and does NOT extend expires_at.
    let (st2, _) = send_proxy_rpc(ss_tok.clone()).await;
    assert_eq!(st2, 200);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let g2 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            db.conn(),
            "proxy",
            &px.id,
            &grant_subject,
        )
        .unwrap()
        .unwrap();
        assert_eq!(g2.session_key, g1.session_key);
        assert_eq!(g2.expires_at, g1.expires_at);
    }

    // 4. After >=5h, next request refreshes last_refreshed_at & extends expires_at by 24h.
    let old_refresh = now_ms() - five_h - 1_000;
    let old_exp = old_refresh + ttl_24h;
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute(
                "UPDATE oauth_single_session_grants
                        SET last_refreshed_at = ?1, last_seen = ?1, expires_at = ?2
                      WHERE target_kind = 'proxy' AND target_id = ?3 AND grant_subject = ?4",
                rusqlite::params![old_refresh, old_exp, &px.id, &grant_subject],
            )
            .unwrap();
    }
    let (st3, _) = send_proxy_rpc(ss_tok.clone()).await;
    assert_eq!(st3, 200);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let g3 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            db.conn(),
            "proxy",
            &px.id,
            &grant_subject,
        )
        .unwrap()
        .unwrap();
        assert_eq!(g3.session_key, g1.session_key);
        assert!(g3.last_refreshed_at > old_refresh);
        assert_eq!(g3.expires_at, g3.last_refreshed_at + ttl_24h);
    }

    // 5. After >24h expiry, next request rolls over to a new 24h session_key.
    let expired_ts = now_ms() - 10_000;
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute(
                "UPDATE oauth_single_session_grants
                        SET expires_at = ?1
                      WHERE target_kind = 'proxy' AND target_id = ?2 AND grant_subject = ?3",
                rusqlite::params![expired_ts, &px.id, &grant_subject],
            )
            .unwrap();
    }
    let (st4, _) = send_proxy_rpc(ss_tok).await;
    assert_eq!(st4, 200);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let g4 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            db.conn(),
            "proxy",
            &px.id,
            &grant_subject,
        )
        .unwrap()
        .unwrap();
        assert_ne!(g4.session_key, g1.session_key);
        assert_eq!(g4.expires_at, g4.created_at + ttl_24h);
    }

    state.control.proxy_hub.stop_all(&state, now_ms());
}

#[tokio::test]
async fn as_d2_coordinated_tools_list_merge_json_and_sse_and_scope_gating() {
    let state = test_state();
    let now = 1_700_000_000_000i64;

    // Mock upstream serving JSON on /mcp and Streamable SSE on /mcp-sse
    let app = Router::new()
        .route(
            "/mcp",
            post(|Json(body): Json<Value>| async move {
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "tools/list" => json!({
                        "tools": [{ "name": "find_symbol", "description": "Upstream symbol tool" }]
                    }),
                    "tools/call" => json!({
                        "content": [{ "type": "text", "text": "upstream-ok" }],
                        "isError": false
                    }),
                    _ => json!({ "ok": true }),
                };
                Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }),
        )
        .route(
            "/mcp-sse",
            post(|Json(body): Json<Value>| async move {
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{ "name": "find_symbol_sse", "description": "SSE tool" }]
                    }
                });
                let sse = format!("event: message\ndata: {payload}\n\n");
                Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from(sse))
                    .unwrap()
            }),
        );
    let upstream_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (up_stop_tx, up_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, app)
            .with_graceful_shutdown(async move {
                match up_stop_rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await;
    });

    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("coord-merge-px".into()),
                title: "Coord Merge".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:{upstream_port}"),
                transport: "streamable".into(),
                timeout_ms: 10_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap()
    };

    // Enable global Agent Support config
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::agent_support::save_config(
            db.conn(),
            &state.runtime.master_key.key,
            &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                enabled: true,
                provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                app_id: "99001".into(),
                installation_id: "777001".into(),
                private_key_pem: Some(crate::agent_support::tests::TEST_PRIVATE_PEM.into()),
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into()],
                default_labels: vec!["agent-support".into()],
            },
            now,
        )
        .unwrap();
    }

    let started = state
        .control
        .proxy_hub
        .start(&state, &px.id, true, now)
        .await
        .unwrap();

    let post_rpc = |port: u16,
                    path: &'static str,
                    auth: Option<String>,
                    host_hdr: Option<&'static str>,
                    body: Value| async move {
        let url = local_url(port, path);
        tokio::task::spawn_blocking(move || {
            let mut req = ureq::post(&url).set("content-type", "application/json");
            if let Some(a) = auth {
                req = req.set("authorization", &a);
            }
            if let Some(h) = host_hdr {
                req = req.set("x-forwarded-host", h);
            }
            match req.send_string(&body.to_string()) {
                Ok(r) => (r.status(), r.into_string().unwrap_or_default()),
                Err(ureq::Error::Status(code, r)) => (code, r.into_string().unwrap_or_default()),
                Err(e) => panic!("request failed: {e}"),
            }
        })
        .await
        .unwrap()
    };

    // 1. Transparent mode NEVER injects agent_support.create_issue
    let (st_t, raw_t) = post_rpc(
        started.actual_port,
        "/mcp",
        None,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_t, 200);
    let val_t: Value = serde_json::from_str(&raw_t).unwrap();
    let names_t: Vec<&str> = val_t["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names_t, vec!["find_symbol"]);

    // 2. Switch to coordinated mode (passthrough still on):
    //    Public request with passthrough MUST be rejected fail-closed with 403!
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::update_proxy(
            db.conn(),
            &px.id,
            &ProxyInstancePatch {
                mcp_mode: Some(repo::MCP_MODE_COORDINATED.into()),
                ..Default::default()
            },
            now + 10,
        )
        .unwrap();
    }
    let (st_pub_deny, raw_pub_deny) = post_rpc(
        started.actual_port,
        "/mcp",
        None,
        Some("proxy.example.com"),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_pub_deny, 403);
    assert!(raw_pub_deny.contains("coordinated_requires_edge_auth"));

    // 3. Switch to Edge Bearer auth with 2 tokens: one upstream-only (no scopes), one with gh:write.
    let (tok_plain, tok_scoped) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::set_auth_methods(
            db.conn(),
            &px.id,
            &[ProxyAuthMethod {
                method: "bearer".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now + 20,
            }],
            now + 20,
        )
        .unwrap();
        let t1 = repo::create_token(
            db.conn(),
            &px.id,
            None,
            now + 21,
            &state.runtime.token_pepper,
        )
        .unwrap();
        let t2 = repo::create_token_with_scopes(
            db.conn(),
            &px.id,
            None,
            &["gh:write".into()],
            now + 22,
            &state.runtime.token_pepper,
        )
        .unwrap();
        (t1.plaintext, t2.plaintext)
    };

    // 3a. Upstream-only Bearer token does NOT see agent_support.create_issue in tools/list
    //     and gets 403 insufficient_scope on tools/call agent_support.create_issue.
    let (st_no_scope, raw_no_scope) = post_rpc(
        started.actual_port,
        "/mcp",
        Some(format!("Bearer {tok_plain}")),
        None,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_no_scope, 200);
    let val_no_scope: Value = serde_json::from_str(&raw_no_scope).unwrap();
    let names_no_scope: Vec<&str> = val_no_scope["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names_no_scope, vec!["find_symbol"]);

    let (st_call_deny, raw_call_deny) = post_rpc(
        started.actual_port,
        "/mcp",
        Some(format!("Bearer {tok_plain}")),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "agent_support.create_issue", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st_call_deny, 403);
    assert!(raw_call_deny.contains("insufficient_scope"));

    // 3b. Scoped Bearer token (gh:write) gets merged tools/list on BOTH JSON and SSE endpoints!
    let (st_json, raw_json) = post_rpc(
        started.actual_port,
        "/mcp",
        Some(format!("Bearer {tok_scoped}")),
        None,
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_json, 200);
    let val_json: Value = serde_json::from_str(&raw_json).unwrap();
    let names_json: Vec<&str> = val_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names_json,
        vec!["find_symbol", "agent_support.create_issue"]
    );

    let (st_sse, raw_sse) = post_rpc(
        started.actual_port,
        "/mcp-sse",
        Some(format!("Bearer {tok_scoped}")),
        None,
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_sse, 200);
    assert!(raw_sse.contains("event: message"));
    assert!(raw_sse.contains("find_symbol_sse"));
    assert!(raw_sse.contains("agent_support.create_issue"));

    // 3c. Disabling global Agent Support removes agent_support.create_issue from tools/list.
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::agent_support::save_config(
            db.conn(),
            &state.runtime.master_key.key,
            &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                enabled: false,
                provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                app_id: "99001".into(),
                installation_id: "777001".into(),
                private_key_pem: None,
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into()],
                default_labels: vec!["agent-support".into()],
            },
            now + 30,
        )
        .unwrap();
    }
    let (st_off, raw_off) = post_rpc(
        started.actual_port,
        "/mcp",
        Some(format!("Bearer {tok_scoped}")),
        None,
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st_off, 200);
    let val_off: Value = serde_json::from_str(&raw_off).unwrap();
    let names_off: Vec<&str> = val_off["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names_off, vec!["find_symbol"]);

    state.control.proxy_hub.stop_all(&state, now_ms());
    let _ = up_stop_tx.send(());
}

#[tokio::test]
async fn as_d2_coordinated_tools_call_local_intercept_rate_limit_and_audit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = test_state();
    let now = 1_700_000_000_000i64;
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let up_counter = Arc::clone(&upstream_calls);

    // Mock upstream MCP server counting requests
    let upstream_app = Router::new().route(
        "/mcp",
        post(move |Json(body): Json<Value>| {
            let c = Arc::clone(&up_counter);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                let id = body.get("id").cloned().unwrap_or(json!(1));
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": "upstream-handled" }] }
                }))
            }
        }),
    );
    let up_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let (up_stop_tx, up_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, upstream_app)
            .with_graceful_shutdown(async move {
                match up_stop_rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await;
    });

    // Mock GitHub API server recording created issue payloads
    let gh_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    let gh_bodies_srv = Arc::clone(&gh_bodies);
    let gh_app = Router::new()
            .route(
                "/app/installations/777001/access_tokens",
                // Drain incoming POST bytes before responding to mitigate macOS/BSD RST on unread sockets (`os error 22`).
                post(|_body: axum::body::Bytes| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "token": "ghs_proxy_coord_mock_token",
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/repos/five-zombie/mcp-stio/issues",
                post(move |Json(body): Json<Value>| {
                    let store = Arc::clone(&gh_bodies_srv);
                    async move {
                        let num = {
                            let mut g = store.lock().unwrap();
                            g.push(body);
                            g.len() as u64 + 100
                        };
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "number": num,
                                "html_url": format!("https://github.com/five-zombie/mcp-stio/issues/{num}"),
                                "user": { "login": "mcp-studio-bot[bot]" }
                            })),
                        )
                    }
                }),
            );
    let gh_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
    let gh_port = gh_listener.local_addr().unwrap().port();
    let (gh_stop_tx, gh_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(gh_listener, gh_app)
            .with_graceful_shutdown(async move {
                match gh_stop_rx.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await;
    });
    *mcp_studio_core::lock(&state.runtime.github_api_test_endpoint) = Some((
        format!("http://{LOOPBACK}:{gh_port}"),
        SsrfPolicy {
            allow_private_dev: true,
        },
    ));

    // Configure global Agent Support + 2 coordinated proxies (to verify rate-limit isolation)
    let (px_a, tok_a, px_b, tok_b) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::agent_support::save_config(
            db.conn(),
            &state.runtime.master_key.key,
            &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                enabled: true,
                provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                app_id: "99001".into(),
                installation_id: "777001".into(),
                private_key_pem: Some(crate::agent_support::tests::TEST_PRIVATE_PEM.into()),
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into()],
                default_labels: vec!["agent-support".into()],
            },
            now,
        )
        .unwrap();

        let make_px = |slug: &str, title: &str| {
            let p = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some(slug.into()),
                    title: title.into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: format!("{LOOPBACK}:{up_port}"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            let p = repo::update_proxy(
                db.conn(),
                &p.id,
                &ProxyInstancePatch {
                    mcp_mode: Some(repo::MCP_MODE_COORDINATED.into()),
                    ..Default::default()
                },
                now + 1,
            )
            .unwrap();
            repo::set_auth_methods(
                db.conn(),
                &p.id,
                &[ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now + 2,
                }],
                now + 2,
            )
            .unwrap();
            let tok = repo::create_token_with_scopes(
                db.conn(),
                &p.id,
                None,
                &["agent_support:write".into()],
                now + 3,
                &state.runtime.token_pepper,
            )
            .unwrap();
            (p, tok.plaintext)
        };
        let (pa, ta) = make_px("serena-coord", "Serena Coordinated");
        let (pb, tb) = make_px("other-coord", "Other Coordinated");
        (pa, ta, pb, tb)
    };

    let started_a = state
        .control
        .proxy_hub
        .start(&state, &px_a.id, true, now)
        .await
        .unwrap();
    let started_b = state
        .control
        .proxy_hub
        .start(&state, &px_b.id, true, now)
        .await
        .unwrap();

    let call_proxy = |port: u16, token: String, payload: Value| async move {
        let url = local_url(port, "/mcp");
        tokio::task::spawn_blocking(move || {
            let r = ureq::post(&url)
                .set("authorization", &format!("Bearer {token}"))
                .set("content-type", "application/json")
                .send_string(&payload.to_string())
                .unwrap();
            serde_json::from_str::<Value>(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap()
    };

    // 1. Missing explicit `repo` is rejected locally without touching upstream
    let err_missing_repo = call_proxy(
        started_a.actual_port,
        tok_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "title": "Missing repo test",
                    "body": "Should fail because repo is required on proxy"
                }
            }
        }),
    )
    .await;
    assert_eq!(err_missing_repo["error"]["data"]["code"], "invalid_params");
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

    // 2. Disallowed repo is rejected locally without touching upstream
    let err_bad_repo = call_proxy(
        started_a.actual_port,
        tok_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "evil/repo",
                    "title": "Bad repo test",
                    "body": "Should fail allowlist"
                }
            }
        }),
    )
    .await;
    assert_eq!(err_bad_repo["error"]["data"]["code"], "repo_not_allowed");
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

    // 3. Valid call executes locally against mock GitHub API (zero upstream calls!)
    let ok_resp = call_proxy(
        started_a.actual_port,
        tok_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "five-zombie/mcp-stio",
                    "title": "Proxy coordinated bug report",
                    "body": "Observed proxy issue",
                    "labels": ["bug"]
                }
            }
        }),
    )
    .await;
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);
    let text_out = ok_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("expected tool text output in proxy response: {ok_resp}"));
    let parsed_out: Value = serde_json::from_str(text_out)
        .unwrap_or_else(|e| panic!("expected JSON text output ({e}): {text_out}"));
    assert_eq!(parsed_out["issue_number"], 101);
    assert_eq!(parsed_out["author_login"], "mcp-studio-bot[bot]");
    assert_eq!(parsed_out["labels"], json!(["agent-support", "bug"]));

    // Check GitHub issue payload attribution includes proxy title & slug
    {
        let recorded = gh_bodies.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let body_sent = recorded[0]["body"].as_str().unwrap();
        assert!(body_sent.contains("Proxy: Serena Coordinated (serena-coord)"));
        assert!(body_sent.contains("Antigravity"));
        assert!(body_sent.contains("Gemini 4 Neon"));
    }

    // Check secret-free audit log entry with proxy metadata
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let meta: String = db
                .conn()
                .query_row(
                    "SELECT metadata_json FROM audit_log WHERE action = 'agent_support.create_issue' ORDER BY created_at DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
        assert!(meta.contains(&px_a.id));
        assert!(meta.contains("serena-coord"));
        assert!(!meta.contains("ghs_proxy_coord_mock_token"));
        assert!(!meta.contains("BEGIN PRIVATE KEY"));
    }

    // 4. Upstream tool still forwards cleanly to upstream server
    let up_resp = call_proxy(
        started_a.actual_port,
        tok_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": "find_symbol", "arguments": { "query": "foo" } }
        }),
    )
    .await;
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
    assert_eq!(up_resp["result"]["content"][0]["text"], "upstream-handled");

    // 5. Exhaust Proxy A's rate limit (remaining 9 of 10), confirm Proxy A is rate_limited
    //    while Proxy B remains completely unaffected (`proxy:{proxy_id}` isolation).
    for idx in 0..9 {
        let r = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "repo": "five-zombie/mcp-stio",
                        "title": format!("Rate limit test {idx}"),
                        "body": "Body"
                    }
                }
            }),
        )
        .await;
        assert!(r.get("result").is_some(), "expected ok on call {idx}: {r}");
    }
    let limited = call_proxy(
        started_a.actual_port,
        tok_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "five-zombie/mcp-stio",
                    "title": "Should be limited",
                    "body": "Body"
                }
            }
        }),
    )
    .await;
    assert_eq!(limited["error"]["data"]["code"], "rate_limited");

    let proxy_b_ok = call_proxy(
        started_b.actual_port,
        tok_b,
        json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "five-zombie/mcp-stio",
                    "title": "Proxy B isolated",
                    "body": "Body"
                }
            }
        }),
    )
    .await;
    assert!(
        proxy_b_ok.get("result").is_some(),
        "proxy B must not share proxy A rate limit: {proxy_b_ok}"
    );

    state.control.proxy_hub.stop_all(&state, now_ms());
    let _ = up_stop_tx.send(());
    let _ = gh_stop_tx.send(());
}

#[tokio::test]
async fn sse_merger_stops_immediately_on_client_disconnect() {
    let (upstream_tx, upstream_rx) = mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
    let mut downstream_rx =
        spawn_sse_tools_list_merger(upstream_rx, json!({ "name": "agent_support.create_issue" }));

    // First SSE frame is merged and delivered to the connected downstream client.
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": [{ "name": "find_symbol" }] }
    });
    let frame = format!("event: message\ndata: {payload}\n\n");
    upstream_tx
        .send(Ok(axum::body::Bytes::from(frame)))
        .await
        .unwrap();
    let first = downstream_rx.recv().await.unwrap().unwrap();
    let first_text = std::str::from_utf8(&first).unwrap();
    assert!(first_text.contains("agent_support.create_issue"));

    // Simulate client disconnect by dropping the downstream receiver while upstream is idle.
    drop(downstream_rx);

    // The merger task must observe `tx.closed()` immediately and drop `upstream_rx`.
    tokio::time::timeout(Duration::from_millis(250), upstream_tx.closed())
        .await
        .expect("SSE merger must drop upstream_rx promptly when client disconnects");
    assert!(
        upstream_tx
            .send(Ok(axum::body::Bytes::from("data: ping\n\n")))
            .await
            .is_err()
    );
}

#[test]
fn t_sh_11_evaluate_proxy_cors_fails_closed_on_db_error() {
    use std::sync::atomic::Ordering;

    let state = test_state();
    let now = 1_700_000_099_000i64;
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("tsh11-cors-px".into()),
                title: "TSH11 CORS Proxy".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:19997"),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        db.conn().execute("DROP TABLE proxy_tunnels", []).unwrap();
        px
    };

    let err = evaluate_proxy_cors(&state, &px, &HeaderMap::new(), false).unwrap_err();
    assert!(err.contains("proxy tunnel config"), "{err}");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn t_f46a_2_evaluate_proxy_cors_fails_closed_on_corrupt_json() {
    use std::sync::atomic::Ordering;

    let state = test_state();
    let now = 1_700_000_100_000i64;
    let mut px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("tf46a2-cors-px".into()),
                title: "TF46A2 CORS Proxy".into(),
                description: String::new(),
                host: LOOPBACK.into(),
                preferred_port: None,
                target_url: format!("{LOOPBACK}:19996"),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: true,
                auto_start: false,
            },
            now,
        )
        .unwrap()
    };
    px.cors_json = "{not-valid-json".into();

    let err = evaluate_proxy_cors(&state, &px, &HeaderMap::new(), false).unwrap_err();
    assert!(err.contains("cors_json"), "{err}");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn t_sh_12_proxy_start_and_tunnel_start_fail_closed_on_policy_db_error() {
    use std::sync::atomic::Ordering;

    let state = test_state();
    let now = 1_700_000_120_000i64;
    let pid = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = repo::create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("tsh12-policy-px".into()),
                title: "TSH12 Policy Proxy".into(),
                description: String::new(),
                host: "0.0.0.0".into(),
                preferred_port: None,
                target_url: "https://example.com/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: false,
                auto_start: false,
            },
            now,
        )
        .unwrap();
        repo::upsert_tunnel(db.conn(), &px.id, "cloudflare", None, None, now).unwrap();
        db.conn()
            .execute("DROP TABLE proxy_auth_methods", [])
            .unwrap();
        px.id
    };

    let start_err = state
        .control
        .proxy_hub
        .start(&state, &pid, false, now)
        .await
        .unwrap_err();
    assert_eq!(start_err.code, "db_error");
    let tun_err = state
        .control
        .proxy_hub
        .start_tunnel(&state, &pid, now)
        .unwrap_err();
    assert_eq!(tun_err.code, "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );
}
