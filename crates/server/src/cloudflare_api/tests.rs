use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, patch};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::client::*;
use super::guards::*;
use super::handlers::*;
use super::*;
use crate::config::Config;
use crate::control::{self, now_ms};
use crate::http;
use crate::logging::Logger;
use crate::tools::ToolRuntime;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::tunnels::{CF_REMOTE_OWNER_WORKSPACE, CloudflareRemoteTunnelConfig};
use mcp_studio_storage::workspaces;

const CP_HOST: &str = "127.0.0.1:8787";
const LEAST_PRIV_TOKEN: &str = "cf_tok_least_priv_123";
const OVERPRIV_USER_TOKENS: &str = "cf_tok_global_user_admin";
const OVERPRIV_IAM_MEMBERS: &str = "cf_tok_account_iam_admin";
const OVERPRIV_WORKERS: &str = "cf_tok_workers_all_access";

fn encode_b64_test(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(char::from(ALPHABET[usize::from(b0 >> 2)]));
        out.push(char::from(
            ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[usize::from(b2 & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
fn f36_extracts_account_and_tunnel_id_from_tunnel_token_without_exposing_secret() {
    let raw_json = r#"{"a":"acc_9876543210abcdef","t":"11112222-3333-4444-5555-666677778888","s":"super-secret-bytes"}"#;
    let tok = encode_b64_test(raw_json.as_bytes());
    let (acc, tun) = extract_ids_from_tunnel_token(&tok).unwrap();
    assert_eq!(acc, "acc_9876543210abcdef");
    assert_eq!(tun, "11112222-3333-4444-5555-666677778888");

    // Reject unsafe path injection characters inside decoded payload
    let bad_json = r#"{"a":"../evil","t":"11112222","s":"sec"}"#;
    let bad_tok = encode_b64_test(bad_json.as_bytes());
    assert!(extract_ids_from_tunnel_token(&bad_tok).is_none());

    // Managed DNS comment always stays <= 100 chars for Cloudflare Free plan
    let long_id = "ws-".to_string() + &"a".repeat(140);
    let comment = managed_dns_comment("workspace", &long_id);
    assert!(comment.starts_with("managed-by:mcp-studio:workspace:"));
    assert!(comment.len() <= 100);
}

#[test]
fn f36_safe_ingress_merge_preserves_siblings_top_level_fields_and_catchall() {
    let existing = json!({
        "warp-routing": { "enabled": true },
        "ingress": [
            {
                "hostname": "other-app.example.com",
                "service": "http://127.0.0.1:3000"
            },
            {
                "hostname": "old-mcp.example.com",
                "service": "http://127.0.0.1:9100"
            },
            {
                "hostname": "mcp.example.com",
                "path": "/metrics",
                "service": "http://127.0.0.1:9090"
            },
            {
                "service": "http_status:404"
            }
        ]
    });

    let default_cfg = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-0");
    assert_eq!(build_origin_request_json(&default_cfg), json!({}));
    let (default_merged, _) = merge_cloudflare_ingress(
        None,
        "default.example.com",
        None,
        "http://127.0.0.1:9156",
        &build_origin_request_json(&default_cfg),
    );
    assert!(default_merged["ingress"][0].get("originRequest").is_none());

    let mut cfg = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-1");
    cfg.connect_timeout_secs = Some(45);
    cfg.keep_alive_timeout_secs = Some(120);
    cfg.http_host_header = Some("internal.local".into());
    let origin_req = build_origin_request_json(&cfg);
    assert_eq!(
        origin_req,
        json!({
            "connectTimeout": 45,
            "keepAliveTimeout": 120,
            "httpHostHeader": "internal.local",
        })
    );

    let (merged, preserved) = merge_cloudflare_ingress(
        Some(&existing),
        "mcp.example.com",
        Some("old-mcp.example.com"),
        "http://127.0.0.1:9155",
        &origin_req,
    );
    assert_eq!(preserved, 2);
    assert_eq!(merged["warp-routing"]["enabled"], true);

    let rules = merged["ingress"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["hostname"], "other-app.example.com");
    assert_eq!(rules[1]["hostname"], "mcp.example.com");
    assert_eq!(rules[1]["path"], "/metrics");
    assert_eq!(rules[2]["hostname"], "mcp.example.com");
    assert_eq!(rules[2]["service"], "http://127.0.0.1:9155");
    assert_eq!(rules[2]["originRequest"]["connectTimeout"], 45);
    assert_eq!(rules[2]["originRequest"]["keepAliveTimeout"], 120);
    assert_eq!(
        rules[2]["originRequest"]["httpHostHeader"],
        "internal.local"
    );
    assert!(rules[3].get("hostname").is_none());
    assert_eq!(rules[3]["service"], "http_status:404");
}

#[derive(Default)]
struct MockCfState {
    config_source: String,
    tunnel_config: Value,
    dns_records: Vec<Value>,
    put_calls: usize,
    dns_post_calls: usize,
    dns_patch_calls: usize,
    dns_delete_calls: usize,
}

fn bearer_from(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("")
}

fn is_known_active_token(tok: &str) -> bool {
    matches!(
        tok,
        LEAST_PRIV_TOKEN | OVERPRIV_USER_TOKENS | OVERPRIV_IAM_MEMBERS | OVERPRIV_WORKERS
    )
}

fn forbidden_json() -> (StatusCode, Json<Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "success": false,
            "errors": [{ "code": 9109, "message": "Unauthorized to access requested resource" }]
        })),
    )
}

async fn spawn_mock_cloudflare_api(initial: MockCfState) -> (String, Arc<Mutex<MockCfState>>) {
    let shared = Arc::new(Mutex::new(initial));
    let st_get_cfg = shared.clone();
    let st_put_cfg = shared.clone();
    let st_dns_get = shared.clone();
    let st_dns_post = shared.clone();
    let st_dns_patch = shared.clone();
    let st_dns_delete = shared.clone();

    let app = Router::new()
            .route(
                "/client/v4/user/tokens/verify",
                get(|headers: HeaderMap| async move {
                    let tok = bearer_from(&headers);
                    if is_known_active_token(tok) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": { "id": "tok_01", "status": "active" }
                            })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/user/tokens",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_USER_TOKENS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [{ "id": "tok_admin" }] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/members",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_IAM_MEMBERS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [{ "id": "mem_1" }] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/scripts",
                get(|headers: HeaderMap| async move {
                    // Simulate Cloudflare's real behavior where `/workers/scripts` returns an empty
                    // `200 OK` list even for tunnel-only account tokens when no Workers exist.
                    if is_known_active_token(bearer_from(&headers)) {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/subdomain",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_WORKERS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": { "subdomain": "dev" } })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/cfd_tunnel/{tun}/configurations",
                get(move |headers: HeaderMap| {
                    let st = st_get_cfg.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let g = st.lock().unwrap();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": {
                                    "source": g.config_source,
                                    "config": g.tunnel_config,
                                }
                            })),
                        )
                    }
                })
                .put(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let st = st_put_cfg.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let mut g = st.lock().unwrap();
                        g.tunnel_config = body.get("config").cloned().unwrap_or(Value::Null);
                        g.put_calls += 1;
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": { "config": g.tunnel_config }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/client/v4/zones",
                get(
                    |headers: HeaderMap,
                     Query(q): Query<std::collections::HashMap<String, String>>| async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let all = vec![
                            json!({ "id": "zone_agentdev_01", "name": "agentdev.web.id" }),
                            json!({ "id": "zone_studio_02", "name": "mcpstudio.dev" }),
                        ];
                        let res = match q.get("name").map(String::as_str) {
                            Some(filter_name) if !filter_name.is_empty() => all
                                .into_iter()
                                .filter(|z| z["name"].as_str() == Some(filter_name))
                                .collect::<Vec<_>>(),
                            _ => all,
                        };
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": res })),
                        )
                    },
                ),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records",
                get(
                    move |headers: HeaderMap,
                          Query(q): Query<std::collections::HashMap<String, String>>| {
                        let st = st_dns_get.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let name = q.get("name").cloned().unwrap_or_default();
                            let g = st.lock().unwrap();
                            let filtered: Vec<Value> = g
                                .dns_records
                                .iter()
                                .filter(|r| {
                                    name.is_empty()
                                        || r.get("name")
                                            .and_then(Value::as_str)
                                            .is_some_and(|n| n.eq_ignore_ascii_case(&name))
                                })
                                .cloned()
                                .collect();
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": filtered })),
                            )
                        }
                    },
                )
                .post(move |headers: HeaderMap, Json(mut body): Json<Value>| {
                    let st = st_dns_post.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let mut g = st.lock().unwrap();
                        g.dns_post_calls += 1;
                        let id = format!("rec_{}", g.dns_post_calls);
                        body.as_object_mut().unwrap().insert("id".into(), json!(id));
                        g.dns_records.push(body.clone());
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": body })),
                        )
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records/{rid}",
                patch(
                    move |headers: HeaderMap,
                          Path((_zid, rid)): Path<(String, String)>,
                          Json(body): Json<Value>| {
                        let st = st_dns_patch.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let mut g = st.lock().unwrap();
                            g.dns_patch_calls += 1;
                            for rec in &mut g.dns_records {
                                if rec.get("id").and_then(Value::as_str) == Some(rid.as_str())
                                    && let Some(obj) = rec.as_object_mut()
                                    && let Some(b_obj) = body.as_object()
                                {
                                    for (k, v) in b_obj {
                                        obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": body })),
                            )
                        }
                    },
                )
                .delete(
                    move |headers: HeaderMap, Path((_zid, rid)): Path<(String, String)>| {
                        let st = st_dns_delete.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let mut g = st.lock().unwrap();
                            g.dns_delete_calls += 1;
                            g.dns_records
                                .retain(|r| r.get("id").and_then(Value::as_str) != Some(rid.as_str()));
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": { "id": rid } })),
                            )
                        }
                    },
                ),
            );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/client/v4"), shared)
}

#[tokio::test]
async fn f36_end_to_end_least_privilege_token_zones_ownership_guards_and_auto_port_sync() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f36-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    // Start mock Cloudflare API v4 with an existing user-owned sibling app ("blog.agentdev.web.id")
    // and an existing external user DNS record ("home.agentdev.web.id")
    let (mock_base, mock_state) = spawn_mock_cloudflare_api(MockCfState {
            config_source: "cloudflare".into(),
            tunnel_config: json!({
                "ingress": [
                    { "hostname": "blog.agentdev.web.id", "service": format!("{}://127.0.0.1:8080", "http") },
                    { "hostname": "manual-adopt.agentdev.web.id", "service": format!("{}://127.0.0.1:9999", "http") },
                    { "service": "http_status:404" }
                ]
            }),
            dns_records: vec![
                json!({
                    "id": "rec_ext_home",
                    "type": "CNAME",
                    "name": "home.agentdev.web.id",
                    "content": "other-service.example.net",
                    "proxied": true,
                    "ttl": 1,
                    "comment": "user-manual-home-server"
                }),
                json!({
                    "id": "rec_manual_same_tunnel",
                    "type": "CNAME",
                    "name": "manual-adopt.agentdev.web.id",
                    "content": "tun_uuid_9000.cfargotunnel.com",
                    "proxied": true,
                    "ttl": 1,
                    "comment": ""
                }),
            ],
            put_calls: 0,
            dns_post_calls: 0,
            dns_patch_calls: 0,
            dns_delete_calls: 0,
        })
        .await;

    let dev_policy = SsrfPolicy {
        allow_private_dev: true,
    };
    *mcp_studio_core::lock(&state.control.cf_test_endpoint) = Some((mock_base.clone(), dev_policy));

    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (cookie, csrf, ws_id) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
        let t = mcp_studio_storage::accounts::new_token();
        let c = mcp_studio_storage::accounts::new_token();
        let th = mcp_studio_storage::accounts::token_hash(&t);
        let ch = mcp_studio_storage::accounts::token_hash(&c);
        mcp_studio_storage::accounts::insert_session(
            db.conn(),
            &mcp_studio_storage::accounts::NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id: 1,
                now: now_ms(),
                expires_at: now_ms() + 3_600_000,
                ip: Some("127.0.0.1"),
                user_agent: None,
            },
        )
        .unwrap();

        let ws = workspaces::create(
            db.conn(),
            &workspaces::NewWorkspace {
                slug: "cf-remote-ws".into(),
                title: "CF Remote WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19450),
                mcp_name: "cf-remote".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        (format!("mcp_studio_session={t}"), c, ws.id)
    };

    // Store TUNNEL_TOKEN via PUT /api/v1/workspaces/{id}/tunnel
    let raw_tun_token =
        encode_b64_test(br#"{"a":"acc_cf_42","t":"tun_uuid_9000","s":"secret_never_exposed"}"#);
    let app = control::router(state.clone());
    let put_tun = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "provider": "cloudflare",
                        "token": raw_tun_token,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_tun.status(), StatusCode::OK);

    // 1. Over-privileged API Tokens (User Tokens Admin, Account IAM Members, Workers All-Access)
    //    MUST be rejected with 422 `overprivileged_api_token` and NEVER stored in SQLite `secrets`!
    for bad_tok in [OVERPRIV_USER_TOKENS, OVERPRIV_IAM_MEMBERS, OVERPRIV_WORKERS] {
        let res_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "api_token": bad_tok,
                            "save_token_as_global": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let err_bytes = res_bad.into_body().collect().await.unwrap().to_bytes();
        let err_json: Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["error"]["code"], "overprivileged_api_token");
    }
    // Verify zero API token was persisted after all 3 over-privileged attempts
    {
        let ctx_check = resolve_workspace_context(&state, &ws_id).ok().unwrap();
        assert_eq!(ctx_check.api_token_source(), "none");
        assert!(ctx_check.api_token.is_none());
    }

    // 2. Non-loopback origin_host (e.g. LAN relay `192.168.1.50`) and reserved/apex subdomains
    //    MUST be rejected with 422 `invalid_config`
    let res_lan = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "origin_host": "192.168.1.50",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_lan.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Save valid least-privilege API Token + fetch authorized domain dropdown list
    let put_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "api_token": LEAST_PRIV_TOKEN,
                        "save_token_as_global": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_tok.status(), StatusCode::OK);

    let zones_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zones_resp.status(), StatusCode::OK);
    let zones_bytes = zones_resp.into_body().collect().await.unwrap().to_bytes();
    let zones_json: Value = serde_json::from_slice(&zones_bytes).unwrap();
    assert_eq!(zones_json["data"]["zones"].as_array().unwrap().len(), 2);
    assert_eq!(zones_json["data"]["zones"][0]["name"], "agentdev.web.id");
    assert_eq!(zones_json["data"]["zones"][0]["external_count"], 3);
    let routes_arr = zones_json["data"]["routes"].as_array().unwrap();
    assert!(
        routes_arr
            .iter()
            .any(|r| r["hostname"] == "blog.agentdev.web.id" && r["ownership"] == "external")
    );
    assert!(
        routes_arr
            .iter()
            .any(|r| r["hostname"] == "home.agentdev.web.id" && r["ownership"] == "external")
    );
    assert!(routes_arr.iter().any(|r| {
        r["hostname"] == "manual-adopt.agentdev.web.id" && r["ownership"] == "external"
    }));

    // 4. Anti-hijacking Guard A: selecting `blog.agentdev.web.id` (marked External in Tunnel ingress)
    //    MUST immediately reject PUT with `409 external_resource_protected`!
    let put_hijack_ingress = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "zone_id": "zone_agentdev_01",
                        "zone_name": "agentdev.web.id",
                        "subdomain": "blog",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_hijack_ingress.status(), StatusCode::CONFLICT);
    let hijack_ing_json: Value = serde_json::from_slice(
        &put_hijack_ingress
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        hijack_ing_json["error"]["code"],
        "external_resource_protected"
    );
    assert_eq!(mock_state.lock().unwrap().put_calls, 0);

    // 5. Anti-hijacking Guard B: selecting `home.agentdev.web.id` (marked External in Zone DNS)
    //    MUST immediately reject PUT with `409 external_resource_protected` and perform ZERO ingress PUTs!
    let put_hijack_dns = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "zone_id": "zone_agentdev_01",
                        "zone_name": "agentdev.web.id",
                        "subdomain": "home",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_hijack_dns.status(), StatusCode::CONFLICT);
    let hijack_dns_json: Value = serde_json::from_slice(
        &put_hijack_dns
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        hijack_dns_json["error"]["code"],
        "external_resource_protected"
    );
    assert_eq!(mock_state.lock().unwrap().put_calls, 0);
    assert_eq!(mock_state.lock().unwrap().dns_patch_calls, 0);

    // 5b. Manual route without `managed-by:mcp-studio:...` comment (`manual-adopt.agentdev.web.id`)
    //     MUST be rejected with `409 external_resource_protected` (no auto-adopt hijack)!
    let put_adopt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "zone_id": "zone_agentdev_01",
                        "zone_name": "agentdev.web.id",
                        "subdomain": "manual-adopt",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_adopt.status(), StatusCode::CONFLICT);
    let adopt_err_json: Value =
        serde_json::from_slice(&put_adopt.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        adopt_err_json["error"]["code"],
        "external_resource_protected"
    );
    assert_eq!(mock_state.lock().unwrap().put_calls, 0);
    assert_eq!(mock_state.lock().unwrap().dns_patch_calls, 0);

    // 6. Configure dedicated subdomain `mcp` + selected domain `agentdev.web.id`, loopback `127.0.0.1`,
    //    and custom originRequest timeouts -> automatically composes `mcp.agentdev.web.id` and syncs!
    let put_cf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "zone_id": "zone_agentdev_01",
                        "zone_name": "agentdev.web.id",
                        "subdomain": "mcp",
                        "origin_scheme": "http",
                        "origin_host": "127.0.0.1",
                        "auto_sync_port": true,
                        "manage_dns": true,
                        "dns_proxied": true,
                        "dns_ttl": 1,
                        "connect_timeout_secs": 25,
                        "tls_timeout_secs": 12,
                        "tcp_keep_alive_secs": 40,
                        "keep_alive_timeout_secs": 150,
                        "keep_alive_connections": 64,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_cf.status(), StatusCode::OK);
    let put_cf_bytes = put_cf.into_body().collect().await.unwrap().to_bytes();
    let put_cf_str = String::from_utf8_lossy(&put_cf_bytes);
    assert!(!put_cf_str.contains(LEAST_PRIV_TOKEN));
    assert!(!put_cf_str.contains("secret_never_exposed"));
    let put_cf_json: Value = serde_json::from_slice(&put_cf_bytes).unwrap();
    assert_eq!(
        put_cf_json["data"]["resolved"]["hostname"],
        "mcp.agentdev.web.id"
    );
    assert_eq!(put_cf_json["data"]["resolved"]["dns_record_type"], "CNAME");
    assert_eq!(
        put_cf_json["data"]["resolved"]["effective_service_url"],
        "http://127.0.0.1:19450"
    );

    let sync_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare/sync"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_ok.status(), StatusCode::OK);
    let sync_ok_json: Value =
        serde_json::from_slice(&sync_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(sync_ok_json["data"]["sync"]["dns_action"], "created");
    assert_eq!(sync_ok_json["data"]["sync"]["dns_record_type"], "CNAME");
    assert_eq!(sync_ok_json["data"]["sync"]["preserved_sibling_rules"], 2);
    assert!(
        matches!(
            sync_ok_json["data"]["verify"]["dns_status"].as_str(),
            Some("pending" | "active")
        ),
        "expected post-sync verify outcome: {sync_ok_json}"
    );
    assert!(sync_ok_json["data"]["verify"]["health_status"].is_string());

    // Confirm PUT propagated hostname/public_url to tunnel_config and sync updated tunnel_runtime.
    let expected_host = put_cf_json["data"]["resolved"]["hostname"]
        .as_str()
        .unwrap();
    let expected_public_url = ["https", "://", expected_host].concat();
    let get_ws_tun = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_ws_tun.status(), StatusCode::OK);
    let get_ws_tun_json: Value =
        serde_json::from_slice(&get_ws_tun.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(get_ws_tun_json["data"]["config"]["hostname"], expected_host);
    assert_eq!(
        get_ws_tun_json["data"]["config"]["public_url"],
        expected_public_url
    );
    assert_eq!(
        get_ws_tun_json["data"]["runtime"]["dns_status"],
        sync_ok_json["data"]["verify"]["dns_status"]
    );
    assert!(get_ws_tun_json["data"]["runtime"]["last_checked_at"].is_number());

    let expected_comment = managed_dns_comment(CF_REMOTE_OWNER_WORKSPACE, &ws_id);
    {
        let g = mock_state.lock().unwrap();
        assert_eq!(g.put_calls, 1);
        assert_eq!(g.dns_post_calls, 1);
        let ingress = g.tunnel_config["ingress"].as_array().unwrap();
        assert_eq!(ingress.len(), 4);
        assert_eq!(ingress[0]["hostname"], "blog.agentdev.web.id");
        assert_eq!(ingress[1]["hostname"], "manual-adopt.agentdev.web.id");
        assert_eq!(ingress[2]["hostname"], "mcp.agentdev.web.id");
        assert_eq!(ingress[2]["service"], "http://127.0.0.1:19450");
        assert_eq!(ingress[2]["originRequest"]["connectTimeout"], 25);
        assert_eq!(ingress[2]["originRequest"]["keepAliveTimeout"], 150);
        assert_eq!(ingress[3]["service"], "http_status:404");

        // Created DNS record is index 2 (index 0 is untouched `home`, index 1 is `manual-adopt`)
        assert_eq!(g.dns_records.len(), 3);
        assert_eq!(g.dns_records[0]["name"], "home.agentdev.web.id");
        assert_eq!(g.dns_records[0]["content"], "other-service.example.net");
        assert_eq!(g.dns_records[2]["type"], "CNAME");
        assert_eq!(g.dns_records[2]["name"], "mcp.agentdev.web.id");
        assert_eq!(
            g.dns_records[2]["content"],
            "tun_uuid_9000.cfargotunnel.com"
        );
        assert_eq!(g.dns_records[2]["comment"], expected_comment);
    }

    // 7. Auto-sync port hook: same port (19450) is an O(1) no-op; fallback port (19599) updates
    //    OUR owned ingress rule in-place without touching DNS or sibling apps!
    maybe_spawn_auto_sync_workspace_port_with_endpoint(
        state.clone(),
        ws_id.clone(),
        19450,
        &mock_base,
        dev_policy,
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(mock_state.lock().unwrap().put_calls, 1);

    maybe_spawn_auto_sync_workspace_port_with_endpoint(
        state.clone(),
        ws_id.clone(),
        19599,
        &mock_base,
        dev_policy,
    );
    for _ in 0..40 {
        if mock_state.lock().unwrap().put_calls >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    {
        let g = mock_state.lock().unwrap();
        assert_eq!(g.put_calls, 2);
        assert_eq!(g.dns_patch_calls, 0);
        let ingress = g.tunnel_config["ingress"].as_array().unwrap();
        assert_eq!(ingress[2]["service"], "http://127.0.0.1:19599");
    }

    // 8. Locally-managed tunnel (`source = "local"`) is rejected cleanly with 422
    mock_state.lock().unwrap().config_source = "local".into();
    let ctx_local = resolve_workspace_context(&state, &ws_id).ok().unwrap();
    let err_local = run_sync_and_record(&state, ctx_local, &mock_base, dev_policy, Some(1))
        .await
        .err()
        .unwrap();
    assert_eq!(err_local.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_local.code(), "tunnel_locally_managed");

    // 9. Global Cloudflare settings endpoint (`/api/v1/system/cloudflare`) verifies & stores
    //    shared Account ID, Tunnel ID, and least-privilege API token inherited across workspaces
    mock_state.lock().unwrap().config_source = "cloudflare".into();
    let put_global_overpriv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/system/cloudflare")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": "acc_cf_42",
                        "tunnel_id": "tun_uuid_9000",
                        "api_token": OVERPRIV_WORKERS,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        put_global_overpriv.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let put_global = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/system/cloudflare")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": "acc_cf_42",
                        "tunnel_id": "tun_uuid_9000",
                        "api_token": LEAST_PRIV_TOKEN,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_global.status(), StatusCode::OK);
    let global_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/system/cloudflare")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(global_get.status(), StatusCode::OK);
    let global_json: Value =
        serde_json::from_slice(&global_get.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(global_json["data"]["account_id"], "acc_cf_42");
    assert_eq!(global_json["data"]["tunnel_id"], "tun_uuid_9000");
    assert_eq!(global_json["data"]["has_api_token"], true);
    assert_eq!(global_json["data"]["verification"]["state"], "verified");
    assert_eq!(
        global_json["data"]["sync_targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let ctx_global = resolve_workspace_context(&state, &ws_id).ok().unwrap();
    assert_eq!(ctx_global.account_id.as_deref(), Some("acc_cf_42"));
    assert_eq!(ctx_global.account_id_source, "global");
    assert_eq!(ctx_global.tunnel_id.as_deref(), Some("tun_uuid_9000"));
    assert_eq!(ctx_global.tunnel_id_source, "global");

    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn f36_remove_ingress_rule_preserves_siblings_path_rules_and_catchall() {
    let existing = json!({
        "warp-routing": { "enabled": true },
        "ingress": [
            {
                "hostname": "blog.agentdev.web.id",
                "service": "http://127.0.0.1:3000"
            },
            {
                "hostname": "px-old.agentdev.web.id",
                "path": "/metrics",
                "service": "http://127.0.0.1:9090"
            },
            {
                "hostname": "px-old.agentdev.web.id",
                "service": "http://127.0.0.1:8089"
            },
            {
                "service": "http_status:404"
            }
        ]
    });

    let (updated, removed, siblings) =
        remove_cloudflare_ingress_rule(Some(&existing), "px-old.agentdev.web.id");
    assert_eq!(removed, 1);
    assert_eq!(siblings, 2);
    assert_eq!(updated["warp-routing"]["enabled"], true);
    let rules = updated["ingress"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0]["hostname"], "blog.agentdev.web.id");
    assert_eq!(rules[1]["hostname"], "px-old.agentdev.web.id");
    assert_eq!(rules[1]["path"], "/metrics");
    assert_eq!(rules[2]["service"], "http_status:404");

    // Removing a non-existent hostname is a clean no-op
    let (unchanged, removed_none, siblings_none) =
        remove_cloudflare_ingress_rule(Some(&updated), "missing.agentdev.web.id");
    assert_eq!(removed_none, 0);
    assert_eq!(siblings_none, 2);
    assert_eq!(unchanged["ingress"].as_array().unwrap().len(), 3);
}

#[test]
fn f36_classify_route_ownership_detects_orphaned_studio_routes() {
    let active_owner = KnownStudioOwner {
        owner_type: "proxy".into(),
        owner_id: "px-active".into(),
        owner_name: "active-proxy".into(),
        hostname: "active.agentdev.web.id".into(),
    };
    let known = vec![active_owner];

    let (own_orphan, label_orphan) = classify_route_ownership(
        "stale.agentdev.web.id",
        Some("managed-by:mcp-studio:proxy:px-deleted-123"),
        Some("CNAME"),
        Some("tun_uuid_9000.cfargotunnel.com"),
        Some("tun_uuid_9000"),
        "workspace",
        "ws-1",
        &known,
    );
    assert_eq!(own_orphan, "mcp_studio_orphan");
    assert_eq!(label_orphan, "Orphaned (proxy:px-deleted-123)");

    let (own_other, label_other) = classify_route_ownership(
        "active.agentdev.web.id",
        Some("managed-by:mcp-studio:proxy:px-active"),
        Some("CNAME"),
        Some("tun_uuid_9000.cfargotunnel.com"),
        Some("tun_uuid_9000"),
        "workspace",
        "ws-1",
        &known,
    );
    assert_eq!(own_other, "mcp_studio_other");
    assert_eq!(label_other, "MCP Studio (active-proxy)");
}

#[tokio::test]
async fn f36_proxy_delete_auto_cleans_cloudflare_and_orphan_endpoint_removes_stale_routes() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f36-cleanup-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let (mock_base, mock_state) = spawn_mock_cloudflare_api(MockCfState {
        config_source: "cloudflare".into(),
        tunnel_config: json!({
            "ingress": [
                { "hostname": "blog.agentdev.web.id", "service": "http://127.0.0.1:3000" },
                { "hostname": "stale-px.agentdev.web.id", "service": "http://127.0.0.1:8089" },
                { "service": "http_status:404" }
            ]
        }),
        dns_records: vec![
            json!({
                "id": "rec_ext_home",
                "type": "A",
                "name": "home.agentdev.web.id",
                "content": "203.0.113.10",
                "comment": "Personal landing page"
            }),
            json!({
                "id": "rec_orphan_px",
                "type": "CNAME",
                "name": "stale-px.agentdev.web.id",
                "content": "tun_uuid_9000.cfargotunnel.com",
                "proxied": true,
                "ttl": 1,
                "comment": "managed-by:mcp-studio:proxy:px-deleted-999"
            }),
        ],
        ..MockCfState::default()
    })
    .await;

    *mcp_studio_core::lock(&state.control.cf_test_endpoint) = Some((
        mock_base,
        SsrfPolicy {
            allow_private_dev: true,
        },
    ));

    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (cookie, csrf) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
        let t = mcp_studio_storage::accounts::new_token();
        let c = mcp_studio_storage::accounts::new_token();
        let th = mcp_studio_storage::accounts::token_hash(&t);
        let ch = mcp_studio_storage::accounts::token_hash(&c);
        mcp_studio_storage::accounts::insert_session(
            db.conn(),
            &mcp_studio_storage::accounts::NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id: 1,
                now: now_ms(),
                expires_at: now_ms() + 3_600_000,
                ip: Some("127.0.0.1"),
                user_agent: None,
            },
        )
        .unwrap();
        (format!("mcp_studio_session={t}"), c)
    };

    let app = control::router(state.clone());

    let put_global = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/system/cloudflare")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "account_id": "acc_cf_42",
                        "tunnel_id": "tun_uuid_9000",
                        "api_token": LEAST_PRIV_TOKEN,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_global.status(), StatusCode::OK);

    let ws_dir = dir.join("proj");
    std::fs::create_dir_all(&ws_dir).unwrap();
    let ws_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        workspaces::create(
            db.conn(),
            &workspaces::NewWorkspace {
                slug: "cleanup-test-ws".into(),
                title: "Cleanup Test WS".into(),
                description: String::new(),
                project_dir: ws_dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: Some(9188),
                mcp_name: "cleanup-test".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap()
        .id
    };

    let px_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/proxies")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "Live Proxy",
                        "slug": "live-px",
                        "target_url": "http://127.0.0.1:9999/mcp",
                        "preferred_port": 8089
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(px_create.status(), StatusCode::CREATED);
    let px_json: Value =
        serde_json::from_slice(&px_create.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let px_id = px_json["proxy"]["id"].as_str().unwrap().to_string();

    let put_px_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/proxies/{px_id}/auth"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "mode": "bearer" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_px_auth.status(), StatusCode::OK);

    let put_px_tun = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/proxies/{px_id}/tunnel"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "provider": "cloudflare",
                        "hostname": "live-px.agentdev.web.id",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_px_tun.status(), StatusCode::OK);

    let put_px_cf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/proxies/{px_id}/tunnel/cloudflare"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "zone_id": "zone_agentdev_01",
                        "zone_name": "agentdev.web.id",
                        "subdomain": "live-px",
                        "manage_dns": true,
                        "dns_proxied": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_px_cf.status(), StatusCode::OK);

    let sync_px_cf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/proxies/{px_id}/tunnel/cloudflare/sync"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_px_cf.status(), StatusCode::OK);
    let sync_px_cf_json: Value =
        serde_json::from_slice(&sync_px_cf.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(
        matches!(
            sync_px_cf_json["data"]["verify"]["dns_status"].as_str(),
            Some("pending" | "active")
        ),
        "expected post-sync proxy verify outcome: {sync_px_cf_json}"
    );

    {
        let g = mock_state.lock().unwrap();
        assert!(
            g.dns_records
                .iter()
                .any(|r| r["name"] == "live-px.agentdev.web.id")
        );
        assert!(
            g.tunnel_config["ingress"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["hostname"] == "live-px.agentdev.web.id")
        );
    }

    let del_px = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/proxies/{px_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_px.status(), StatusCode::OK);
    let del_px_json: Value =
        serde_json::from_slice(&del_px.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(del_px_json["deleted"], true);
    assert_eq!(del_px_json["cloudflare_cleanup"]["status"], "ok");
    assert_eq!(
        del_px_json["cloudflare_cleanup"]["hostname"],
        "live-px.agentdev.web.id"
    );
    assert_eq!(del_px_json["cloudflare_cleanup"]["dns_action"], "deleted");
    assert_eq!(
        del_px_json["cloudflare_cleanup"]["ingress_action"],
        "removed"
    );
    {
        let g = mock_state.lock().unwrap();
        assert!(
            !g.dns_records
                .iter()
                .any(|r| r["name"] == "live-px.agentdev.web.id")
        );
        assert!(
            !g.tunnel_config["ingress"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["hostname"] == "live-px.agentdev.web.id")
        );
        assert!(
            g.tunnel_config["ingress"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["hostname"] == "blog.agentdev.web.id")
        );
        assert!(
            g.dns_records
                .iter()
                .any(|r| r["name"] == "home.agentdev.web.id")
        );
    }

    let zones_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zones_res.status(), StatusCode::OK);
    let zones_json: Value =
        serde_json::from_slice(&zones_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let routes = zones_json["data"]["routes"].as_array().unwrap();
    let orphan_route = routes
        .iter()
        .find(|r| r["hostname"] == "stale-px.agentdev.web.id")
        .unwrap();
    assert_eq!(orphan_route["ownership"], "mcp_studio_orphan");
    assert_eq!(
        orphan_route["owner_label"],
        "Orphaned (proxy:px-deleted-999)"
    );

    let reject_ext = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/cleanup-orphan"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "hostname": "home.agentdev.web.id",
                        "zone_id": "zone_agentdev_01"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reject_ext.status(), StatusCode::CONFLICT);
    let reject_ext_json: Value =
        serde_json::from_slice(&reject_ext.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(reject_ext_json["error"]["code"], "route_not_orphan");

    let clean_orphan = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/cleanup-orphan"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "hostname": "stale-px.agentdev.web.id",
                        "zone_id": "zone_agentdev_01"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clean_orphan.status(), StatusCode::OK);
    let clean_orphan_json: Value =
        serde_json::from_slice(&clean_orphan.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(clean_orphan_json["data"]["dns_action"], "deleted");
    assert_eq!(clean_orphan_json["data"]["ingress_action"], "removed");
    {
        let g = mock_state.lock().unwrap();
        assert_eq!(g.dns_delete_calls, 2);
        assert!(
            !g.dns_records
                .iter()
                .any(|r| r["name"] == "stale-px.agentdev.web.id")
        );
        assert!(
            !g.tunnel_config["ingress"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["hostname"] == "stale-px.agentdev.web.id")
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f36_run_sync_and_record_preserves_wire_error_when_outcome_persist_fails() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f36-errpersist-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let (mock_base, _mock_state) = spawn_mock_cloudflare_api(MockCfState {
        config_source: "local".into(),
        ..MockCfState::default()
    })
    .await;

    let mut remote_cfg =
        CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-err-persist");
    remote_cfg.account_id = Some("acc_cf_42".into());
    remote_cfg.tunnel_id = Some("tun_uuid_9000".into());
    remote_cfg.zone_id = Some("zone_agentdev_01".into());
    remote_cfg.zone_name = Some("agentdev.web.id".into());
    remote_cfg.subdomain = Some("mcp".into());

    let ctx = ResolvedOwnerContext {
        owner_type: CF_REMOTE_OWNER_WORKSPACE,
        owner_id: "ws-err-persist".into(),
        provider: "cloudflare".into(),
        hostname: Some("mcp.agentdev.web.id".into()),
        allows_public_auth: true,
        cfg: remote_cfg,
        account_id: Some("acc_cf_42".into()),
        account_id_source: "explicit",
        tunnel_id: Some("tun_uuid_9000".into()),
        tunnel_id_source: "explicit",
        effective_port: Some(19450),
        effective_service_url: Some("http://127.0.0.1:19450".into()),
        has_override_api_token: false,
        has_global_api_token: true,
        api_token: Some(LEAST_PRIV_TOKEN.into()),
    };

    // Drop the table so recording the sync error outcome fails in SQLite;
    // run_sync_and_record must log a warning without swallowing the primary wire error.
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE cloudflare_remote_tunnel_config", [])
            .unwrap();
    }

    let before = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    let dev_policy = SsrfPolicy {
        allow_private_dev: true,
    };
    let err = run_sync_and_record(&state, ctx, &mock_base, dev_policy, Some(1))
        .await
        .err()
        .unwrap();
    assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err.code(), "tunnel_locally_managed");
    let after = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after, before + 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn aud_a2_01_resolve_proxy_context_propagates_tunnel_db_error() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-aud-a2-01-px-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let px_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let px = mcp_studio_storage::proxy_hub::create_proxy(
            db.conn(),
            &mcp_studio_storage::proxy_hub::NewProxyInstance {
                slug: Some("aud-a2-01-px".into()),
                title: "AUD-A2-01 Proxy".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                target_url: "https://example.com/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: false,
                auto_start: false,
            },
            1,
        )
        .unwrap();
        db.conn().execute("DROP TABLE proxy_tunnels", []).unwrap();
        px.id
    };

    let err = resolve_proxy_context(&state, &px_id).err().unwrap();
    assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err.code(), "internal_error");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn aud_a2_02_cloudflare_context_and_known_owners_propagate_db_errors() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-aud-a2-02-cf-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let (ws_id, px_id) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::create(
            db.conn(),
            &workspaces::NewWorkspace {
                slug: "aud-a2-02-ws".into(),
                title: "AUD-A2-02 WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "aud-a2-02".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            1,
        )
        .unwrap();
        let px = mcp_studio_storage::proxy_hub::create_proxy(
            db.conn(),
            &mcp_studio_storage::proxy_hub::NewProxyInstance {
                slug: Some("aud-a2-02-px".into()),
                title: "AUD-A2-02 Proxy".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                target_url: "https://example.com/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: false,
                auto_start: false,
            },
            1,
        )
        .unwrap();
        let mut remote =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id);
        remote.zone_name = Some("agentdev.web.id".into());
        remote.subdomain = Some("app".into());
        tunnels::upsert_cf_remote_config(db.conn(), &remote, 1).unwrap();
        let mut orphan =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, "missing-th");
        orphan.zone_name = Some("agentdev.web.id".into());
        orphan.subdomain = Some("orphan".into());
        orphan.origin_port_override = Some(8080);
        tunnels::upsert_cf_remote_config(db.conn(), &orphan, 1).unwrap();

        // Missing owner row still falls back cleanly when DB query succeeds.
        let owners = collect_known_studio_owners(db.conn()).ok().unwrap();
        assert_eq!(owners.len(), 2);
        assert!(
            owners
                .iter()
                .any(|o| o.owner_id == "missing-th" && o.owner_name == "Tunnel Host: missing-th")
        );

        db.conn()
            .execute("DROP TABLE cloudflare_global_settings", [])
            .unwrap();
        (ws.id, px.id)
    };

    let ws_err = resolve_workspace_context(&state, &ws_id).err().unwrap();
    assert_eq!(ws_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ws_err.code(), "internal_error");

    let px_err = resolve_proxy_context(&state, &px_id).err().unwrap();
    assert_eq!(px_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(px_err.code(), "internal_error");

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE cloudflare_remote_tunnel_config", [])
            .unwrap();
        let owners_err = collect_known_studio_owners(db.conn()).err().unwrap();
        assert_eq!(owners_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(owners_err.code(), "internal_error");
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn t_sh_4_public_auth_flags_fail_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-4-cf-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let (ws_id, px_id) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::create(
            db.conn(),
            &workspaces::NewWorkspace {
                slug: "tsh4-cf-ws".into(),
                title: "TSH4 CF WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "tsh4-cf".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            1,
        )
        .unwrap();
        let px = mcp_studio_storage::proxy_hub::create_proxy(
            db.conn(),
            &mcp_studio_storage::proxy_hub::NewProxyInstance {
                slug: Some("tsh4-cf-px".into()),
                title: "TSH4 CF Proxy".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                target_url: "https://example.com/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: 5_000,
                allow_localhost_target: false,
                auto_start: false,
            },
            1,
        )
        .unwrap();
        db.conn()
            .execute("DROP TABLE workspace_auth_methods", [])
            .unwrap();
        db.conn()
            .execute("DROP TABLE proxy_auth_methods", [])
            .unwrap();
        (ws.id, px.id)
    };

    let ws_err = resolve_workspace_context(&state, &ws_id).err().unwrap();
    assert_eq!(ws_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ws_err.code(), "internal_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );

    let px_err = resolve_proxy_context(&state, &px_id).err().unwrap();
    assert_eq!(px_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(px_err.code(), "internal_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn t_sh_11_read_optional_secret_utf8_fails_closed_on_decrypt_and_utf8_errors() {
    use std::sync::atomic::Ordering;

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-11-cf-{}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        // Absent secret returns Ok(None) without incrementing persist_errors.
        let missing = read_optional_secret_utf8(
            &state,
            db.conn(),
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
            "global token",
        )
        .ok()
        .unwrap();
        assert!(missing.is_none());
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            0
        );

        // Invalid UTF-8 secret fails closed with 500 secret_error.
        secrets::put_secret(
            db.conn(),
            &state.runtime.master_key.key,
            1,
            SecretOwnerType::Tunnel,
            "owner-bad-utf8",
            CF_API_TOKEN_SECRET_NAME,
            &[0xff, 0xfe],
            1,
        )
        .unwrap();
        let utf8_err = read_optional_secret_utf8(
            &state,
            db.conn(),
            SecretOwnerType::Tunnel,
            "owner-bad-utf8",
            CF_API_TOKEN_SECRET_NAME,
            "bad utf8 token",
        )
        .unwrap_err();
        assert_eq!(utf8_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(utf8_err.code(), "secret_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );

        // Corrupt secret row (wrong ciphertext/tag) fails closed with 500 secret_error.
        db.conn().execute("DROP TABLE secrets", []).unwrap();
        let db_err = read_optional_secret_utf8(
            &state,
            db.conn(),
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
            "global token",
        )
        .unwrap_err();
        assert_eq!(db_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(db_err.code(), "secret_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            2
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn resolve_and_verify_zone_rejects_missing_or_invalid_zone_name() {
    let zone_result: Arc<Mutex<Value>> = Arc::new(Mutex::new(json!([])));
    let st_zones = zone_result.clone();
    let app = Router::new().route(
        "/client/v4/zones",
        get(move || {
            let st = st_zones.clone();
            async move {
                let result = st.lock().unwrap().clone();
                (
                    StatusCode::OK,
                    Json(json!({ "success": true, "result": result })),
                )
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}/client/v4");
    let dev_policy = SsrfPolicy {
        allow_private_dev: true,
    };

    let run_resolve = |base: String| {
        tokio::task::spawn_blocking(move || {
            let cfg = CloudflareRemoteTunnelConfig::default_for(
                CF_REMOTE_OWNER_WORKSPACE,
                "ws-zone-test",
            );
            resolve_and_verify_zone_for_hostname(
                &base,
                LEAST_PRIV_TOKEN,
                "mcp.agentdev.web.id",
                &cfg,
                dev_policy,
            )
        })
    };

    // 1. Valid zone name succeeds.
    *zone_result.lock().unwrap() = json!([
        { "id": "zone_agentdev_01", "name": "agentdev.web.id" }
    ]);
    let ok = run_resolve(base.clone()).await.unwrap().unwrap();
    assert_eq!(
        ok,
        (
            "zone_agentdev_01".to_string(),
            "agentdev.web.id".to_string()
        )
    );

    // 2. Missing `name` field fails closed with 502 cloudflare_invalid_response.
    *zone_result.lock().unwrap() = json!([{ "id": "zone_agentdev_01" }]);
    let err = run_resolve(base.clone()).await.unwrap().unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_GATEWAY);
    assert_eq!(err.code, "cloudflare_invalid_response");
    assert!(
        err.message.contains("missing a valid zone name"),
        "unexpected message: {}",
        err.message
    );

    // 3. Non-string `name` field fails closed.
    *zone_result.lock().unwrap() = json!([{ "id": "zone_agentdev_01", "name": 12345 }]);
    let err = run_resolve(base.clone()).await.unwrap().unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_GATEWAY);
    assert_eq!(err.code, "cloudflare_invalid_response");
    assert!(
        err.message.contains("missing a valid zone name"),
        "unexpected message: {}",
        err.message
    );

    // 4. Invalid zone name string fails closed instead of falling back to candidate.
    *zone_result.lock().unwrap() =
        json!([{ "id": "zone_agentdev_01", "name": "bad zone!.example" }]);
    let err = run_resolve(base).await.unwrap().unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_GATEWAY);
    assert_eq!(err.code, "cloudflare_invalid_response");
    assert!(
        err.message.contains("invalid zone name"),
        "unexpected message: {}",
        err.message
    );
}

#[test]
fn parse_cf_error_summary_handles_json_errors_empty_errors_non_json_and_status_codes() {
    let structured = r#"{"errors":[{"code":10000,"message":"Authentication error"},{"message":"Missing scope"}]}"#;
    let err_401 = parse_cf_error_summary(401, structured);
    assert_eq!(err_401.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_401.code, "cloudflare_auth_failed");
    assert!(
        err_401
            .message
            .contains("[10000] Authentication error; Missing scope")
    );

    let empty_errs = r#"{"errors":[]}"#;
    let err_404 = parse_cf_error_summary(404, empty_errs);
    assert_eq!(err_404.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_404.code, "cloudflare_resource_not_found");
    assert!(err_404.message.contains("Cloudflare API returned HTTP 404"));

    let no_errs = r#"{"success":false}"#;
    let err_429 = parse_cf_error_summary(429, no_errs);
    assert_eq!(err_429.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err_429.code, "cloudflare_rate_limited");
    assert!(err_429.message.contains("Cloudflare API returned HTTP 429"));

    let html_body = "<html><body>waf-secret-body</body></html>";
    let err_502 = parse_cf_error_summary(502, html_body);
    assert_eq!(err_502.status, StatusCode::BAD_GATEWAY);
    assert_eq!(err_502.code, "cloudflare_api_error");
    assert!(err_502.message.contains("Cloudflare API returned HTTP 502"));
    assert!(!err_502.message.contains("waf-secret-body"));
}
