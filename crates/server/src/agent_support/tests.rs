//! Unit & integration tests for Agent Support GitHub App Bot (Plan A & Plan B).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::agent_support::{self, AgentSupportConfigInput};
use mcp_studio_storage::db::Db;
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::config::Config;
use crate::control::{SESSION_COOKIE, router};
use crate::http::build_state;
use crate::logging::Logger;
use crate::tools::ToolRuntime;

// RSA 2048 test-only keypair (same fixture family as `auth.rs` RS256 unit tests).
pub(crate) const TEST_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCoz4JQZjMvKoUZ
K7cDwgZKn8cKs5qnFrnnTLYHyipqq822YF7IzeJSMJoN9DSPrUKwKYPznq0EJCIs
Nu7hua0LNoFVtk7WI1G6hdpp+5xogyp1TXWxvsKAzW5vo6SKXaLKcmfG2n/uAu+V
p/kRNnMyhBixYizLU0YfjtpnuugcGUxdhEQd/R5H/JMhsgvgm6sNRmdZhkyBLxKA
6wVCrl6+Nm52vfrCN1+aWmePUrEJXh7Xy9SfZNT0j27H4TOiWIS5S3kZeV30RhQ/
vJPInuGOEiDkJZKBa1uL4xG4LdBrlXeYrwjw/ofAG39upE9lD27ISOqj1yZXfYDL
46+vncjFAgMBAAECggEAApRRvZQjbGJ1ei0i0ksb5TGMG/WZDVnF2qYkV2/5rGfl
K2WcCDtKp7D/WGFkQISIJCzx6TRuZ20GiAf1nigcmxWQHx6xi4i0eBD9rOiV7E6V
//UnzsNRHdIZcvc+103IgZ0+NU/K7FEsZdiLXFZG9d+3w/MFdlovO6b6/JOxdhZF
5oOJQjciYK1oAcGaDpshfyKTGL2TzQhEwwb++AzFhENqgE2MXoM6cFYWsNpRznDU
sbwPnQJ0bAVL/7TRbLZXUWTsDh4P2FlmOq6zPf/0tLgwQ+RgN5SBsTB3sLCx0JlX
5f7s0m+mYHSsAUtK9VOw5s/nGeo7qiG92cB4SYtGGQKBgQDV7JBiUir1DgiB0UYF
n5MrNXqh5VqXIoq4SnldE4dK/zGZbLe82rRht2wvp1/VxyLp4JXql1wwO/CIVg2/
BDJVJdriTLSNonGTRwnPrKPmiGV6/QvED5RPMd3bfm7nOkk9sJaNLgyMtbtUglnK
6XXU8ffKkz5sMVK/dF8wzQs8ewKBgQDKA2emRkX0ajAlggnncdpWwO1Mzn9Dvw/Q
0NZh6L1FlpXD2FZ1+TwIa5YDeWiZilFfzxjv7rog4gdRFmkXzPj83k1pTfA+autT
IYV6G45d7BPpziivRGLRKKjWHw9omzFu5V40EZBF+g+Uko/U1U2stHvmN6oPrXUN
7d+dFkkrvwKBgHwx+yEZ0xayLv4vIRfirO5I/gk/vng/9YlIs2z2CXXg8krAc2uR
DWgttQF1io3yLrLZUDAB7+OQ6PQ+AX0EUrRcZdc78RbJWGbIt0l6US1lwoTEpDAP
W2se6E6l+H0Fub+25bDRKzgFydwmUTscjuwyDkntcjAd8ox0Y09Ru1RBAoGAQPcf
WiW3UYbkvOs47Cl9IfEhX1X5L3w+RdUjXJFQbRSkTTtBcucYG00eDTf6H4aP7NPZ
HTAUw4Zs+/LNEU5ltEx5cKgT3r7btvxMxJwgCKxnKwWVp+fCL6l3woRynB1spFE3
Hl+Xmil04T7Q6o0+UZApWDwGgMwznKsnAomsNlkCgYEAswoHIa62xiE897YxUktt
z9kt/ycWWK/1C7iyHoSifK067sccHFuEF5Tum7nl52c0z6e4Pfcu24eddFs1mkbq
IOhNSXXIvYX7P+nDV5baOcEA5rXNFdRsQKCMGKMw8J4h0N8kYVF8OtxpGNhFQrpn
LW+sxsD83UbTkMOaquwR5Ec=
-----END PRIVATE KEY-----";

const TEST_RSA_N: &str = "qM-CUGYzLyqFGSu3A8IGSp_HCrOapxa550y2B8oqaqvNtmBeyM3iUjCaDfQ0j61CsCmD856tBCQiLDbu4bmtCzaBVbZO1iNRuoXaafucaIMqdU11sb7CgM1ub6Okil2iynJnxtp_7gLvlaf5ETZzMoQYsWIsy1NGH47aZ7roHBlMXYREHf0eR_yTIbIL4JurDUZnWYZMgS8SgOsFQq5evjZudr36wjdfmlpnj1KxCV4e18vUn2TU9I9ux-EzoliEuUt5GXld9EYUP7yTyJ7hjhIg5CWSgWtbi-MRuC3Qa5V3mK8I8P6HwBt_bqRPZQ9uyEjqo9cmV32Ay-Ovr53IxQ";
const TEST_RSA_E: &str = "AQAB";

#[derive(Debug, Clone)]
struct RecordedHttpReq {
    method: String,
    path: String,
    auth: Option<String>,
    api_version: Option<String>,
    body: String,
}

struct MockGitHubServer {
    base_url: String,
    recorded: Arc<Mutex<Vec<RecordedHttpReq>>>,
    token_calls: Arc<AtomicUsize>,
    handle: std::thread::JoinHandle<()>,
}

fn spawn_mock_github_server(max_requests: usize) -> MockGitHubServer {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::<RecordedHttpReq>::new()));
    let token_calls = Arc::new(AtomicUsize::new(0));
    let rec_clone = Arc::clone(&recorded);
    let tok_clone = Arc::clone(&token_calls);

    let handle = std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let req = read_http_request(&mut sock);
            let method = req.method.clone();
            let path = req.path.clone();
            rec_clone.lock().unwrap().push(req);

            let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                ("GET", "/app") => (
                    "200 OK",
                    json!({
                        "id": 99001,
                        "slug": "mcp-studio-bot",
                        "name": "MCP Studio Bot"
                    })
                    .to_string(),
                ),
                ("GET", "/app/installations/777001") => (
                    "200 OK",
                    json!({
                        "id": 777001,
                        "account": { "login": "five-zombie" },
                        "repository_selection": "selected",
                        "permissions": { "issues": "write", "metadata": "read" }
                    })
                    .to_string(),
                ),
                ("POST", "/app/installations/777001/access_tokens") => {
                    let n = tok_clone.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        "201 Created",
                        json!({
                            "token": format!("ghs_mock_install_token_{n}"),
                            "expires_at": "2099-01-01T00:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("POST", "/repos/five-zombie/mcp-stio/issues") => (
                    "201 Created",
                    json!({
                        "number": 42,
                        "html_url": "https://github.com/five-zombie/mcp-stio/issues/42",
                        "user": { "login": "mcp-studio-bot[bot]" }
                    })
                    .to_string(),
                ),
                _ => (
                    "404 Not Found",
                    json!({ "message": "Not Found" }).to_string(),
                ),
            };

            let wire = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = sock.write_all(wire.as_bytes());
        }
    });

    MockGitHubServer {
        base_url: format!("http://{addr}"),
        recorded,
        token_calls,
        handle,
    }
}

fn read_http_request(sock: &mut std::net::TcpStream) -> RecordedHttpReq {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        let n = sock.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&raw[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }

    let split = header_end.unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body =
        String::from_utf8_lossy(&raw[split..raw.len().min(split + content_len)]).into_owned();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut auth = None;
    let mut api_version = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("x-github-api-version") {
                api_version = Some(v.trim().to_string());
            }
        }
    }

    RecordedHttpReq {
        method,
        path,
        auth,
        api_version,
        body,
    }
}

fn dev_policy() -> SsrfPolicy {
    SsrfPolicy {
        allow_private_dev: true,
    }
}

fn open_temp_db(tag: &str) -> (std::path::PathBuf, Db) {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-agent-support-srv-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("t.db");
    let db = Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    (dir, db)
}

fn test_control_state() -> (std::path::PathBuf, crate::http::SharedState, String, String) {
    let (dir, db) = open_temp_db("control");
    let rt = ToolRuntime::new(db, 30_000);
    rt.start_queue();

    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = build_state(&cfg, &dir.to_string_lossy(), rt, None, logger);

    let session_tok = mcp_studio_storage::accounts::new_token();
    let csrf_tok = mcp_studio_storage::accounts::new_token();
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let hash = mcp_studio_storage::accounts::hash_password("TestPass123!").unwrap();
        let user =
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &hash, 1_000)
                .unwrap();
        let now = crate::control::now_ms();
        let tok_hash = mcp_studio_storage::accounts::token_hash(&session_tok);
        let csrf_hash = mcp_studio_storage::accounts::token_hash(&csrf_tok);
        mcp_studio_storage::accounts::insert_session(
            db.conn(),
            &mcp_studio_storage::accounts::NewSession {
                token_hash: &tok_hash,
                csrf_hash: &csrf_hash,
                user_id: user.id,
                now,
                expires_at: now + 3_600_000,
                ip: Some("127.0.0.1"),
                user_agent: Some("test"),
            },
        )
        .unwrap();
    }

    (dir, state, session_tok, csrf_tok)
}

#[test]
fn as_a2_signs_verifiable_rs256_jwt_within_10_minutes_and_caches_installation_token() {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        iat: u64,
        exp: u64,
    }

    let now = now_unix_secs();
    let jwt = sign_github_app_jwt("99001", TEST_PRIVATE_PEM, now).unwrap();

    let dec_key = DecodingKey::from_rsa_components(TEST_RSA_N, TEST_RSA_E).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    let decoded = decode::<Claims>(&jwt, &dec_key, &validation).unwrap();
    assert_eq!(decoded.header.alg, Algorithm::RS256);
    assert_eq!(decoded.claims.iss, "99001");
    assert_eq!(decoded.claims.iat, now - 60);
    assert!(decoded.claims.exp > now);
    assert!(decoded.claims.exp - now <= 600);

    // Exchange + in-memory cache reuse + invalidation on config_updated_at change.
    let MockGitHubServer {
        base_url: base,
        recorded,
        token_calls,
        handle,
    } = spawn_mock_github_server(2);
    let cache = Mutex::new(InstallationTokenCache::default());

    let t1 = get_or_refresh_installation_token(
        &cache,
        &base,
        "99001",
        "777001",
        TEST_PRIVATE_PEM,
        100,
        dev_policy(),
    )
    .unwrap();
    let t2 = get_or_refresh_installation_token(
        &cache,
        &base,
        "99001",
        "777001",
        TEST_PRIVATE_PEM,
        100,
        dev_policy(),
    )
    .unwrap();
    assert_eq!(t1.as_str(), "ghs_mock_install_token_1");
    assert_eq!(t2.as_str(), "ghs_mock_install_token_1");
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        1,
        "second call must hit cache"
    );

    // Updated config timestamp invalidates cache and fetches a fresh token.
    let t3 = get_or_refresh_installation_token(
        &cache,
        &base,
        "99001",
        "777001",
        TEST_PRIVATE_PEM,
        200,
        dev_policy(),
    )
    .unwrap();
    assert_eq!(t3.as_str(), "ghs_mock_install_token_2");
    assert_eq!(token_calls.load(Ordering::SeqCst), 2);

    handle.join().unwrap();
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].auth.as_deref().unwrap().starts_with("Bearer "));
    assert_eq!(reqs[0].api_version.as_deref(), Some("2022-11-28"));
}

#[test]
fn as_b2_parses_github_remotes_and_formats_attribution_block() {
    assert_eq!(
        parse_github_remote_url("https://github.com/five-zombie/mcp-stio.git").as_deref(),
        Some("five-zombie/mcp-stio")
    );
    assert_eq!(
        parse_github_remote_url("git@github.com:five-zombie/mcp-stio.git").as_deref(),
        Some("five-zombie/mcp-stio")
    );
    assert_eq!(
        parse_github_remote_url("ssh://git@github.com/five-zombie/mcp-stio").as_deref(),
        Some("five-zombie/mcp-stio")
    );
    assert_eq!(
        parse_github_remote_url("https://gitlab.com/org/repo.git"),
        None
    );

    let body = format_issue_body_with_attribution(
        "Found a bug in preflight.",
        "Antigravity",
        "Gemini 4 Neon",
        "mcp-studio",
        1_734_350_400_000,
    );
    assert!(body.starts_with("Found a bug in preflight."));
    assert!(body.contains("- **Agent Name:** Antigravity"));
    assert!(body.contains("- **Agent Model:** Gemini 4 Neon"));
    assert!(body.contains("- **Workspace:** mcp-studio"));
    assert!(body.contains("- **Timestamp:** 2024-12-16T12:00:00Z"));
}

#[tokio::test]
async fn as_a3_control_plane_get_put_masking_and_test_connection() {
    let (dir, state, cookie_tok, csrf) = test_control_state();
    let MockGitHubServer {
        base_url: mock_base,
        recorded,
        handle,
        ..
    } = spawn_mock_github_server(3);
    *mcp_studio_core::lock(&state.runtime.github_api_test_endpoint) =
        Some((mock_base, dev_policy()));

    let app = router(state.clone());

    // 1. PUT with invalid PEM is rejected with 422.
    let bad_put = Request::builder()
        .method("PUT")
        .uri("/api/control/agent-support")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie_tok}"))
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "enabled": true,
                "provider": "github_app",
                "app_id": "99001",
                "installation_id": "777001",
                "private_key": "-----BEGIN PRIVATE KEY-----\nnot-valid-rsa\n-----END PRIVATE KEY-----",
                "allowed_repos": ["five-zombie/mcp-stio"],
                "default_labels": ["agent-report"]
            })
            .to_string(),
        ))
        .unwrap();
    let bad_resp = app.clone().oneshot(bad_put).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. PUT with valid RSA PEM saves encrypted key and returns masked response only.
    let put_req = Request::builder()
        .method("PUT")
        .uri("/api/control/agent-support")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie_tok}"))
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "enabled": true,
                "provider": "github_app",
                "app_id": "99001",
                "installation_id": "777001",
                "private_key": TEST_PRIVATE_PEM,
                "allowed_repos": ["five-zombie/mcp-stio"],
                "default_labels": ["agent-report", "triage"]
            })
            .to_string(),
        ))
        .unwrap();
    let put_resp = app.clone().oneshot(put_req).await.unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_bytes = put_resp.into_body().collect().await.unwrap().to_bytes();
    let put_text = String::from_utf8(put_bytes.to_vec()).unwrap();
    assert!(
        !put_text.contains("BEGIN PRIVATE KEY"),
        "PEM must never leak"
    );
    let put_json: Value = serde_json::from_str(&put_text).unwrap();
    assert_eq!(put_json["data"]["enabled"], true);
    assert_eq!(put_json["data"]["has_private_key"], true);
    assert!(put_json["data"]["private_key_masked"].as_str().is_some());

    // 3. GET returns masked view without raw private key.
    let get_req = Request::builder()
        .method("GET")
        .uri("/api/control/agent-support")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie_tok}"))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
    let get_text = String::from_utf8(get_bytes.to_vec()).unwrap();
    assert!(!get_text.contains("BEGIN PRIVATE KEY"));
    let get_json: Value = serde_json::from_str(&get_text).unwrap();
    assert_eq!(get_json["data"]["app_id"], "99001");
    assert_eq!(get_json["data"]["installation_id"], "777001");
    assert_eq!(get_json["data"]["has_private_key"], true);

    // 4. POST /api/control/agent-support/test verifies saved credentials against mock GitHub API.
    let test_req = Request::builder()
        .method("POST")
        .uri("/api/control/agent-support/test")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie_tok}"))
        .header("x-csrf-token", &csrf)
        .body(Body::empty())
        .unwrap();
    let test_resp = app.oneshot(test_req).await.unwrap();
    assert_eq!(test_resp.status(), StatusCode::OK);
    let test_bytes = test_resp.into_body().collect().await.unwrap().to_bytes();
    let test_text = String::from_utf8(test_bytes.to_vec()).unwrap();
    assert!(
        !test_text.contains("ghs_mock_install_token"),
        "raw installation token must never leak in test endpoint response"
    );
    let test_json: Value = serde_json::from_str(&test_text).unwrap();
    assert_eq!(test_json["data"]["ok"], true);
    assert_eq!(test_json["data"]["app_slug"], "mcp-studio-bot");
    assert_eq!(test_json["data"]["bot_login"], "mcp-studio-bot[bot]");
    assert_eq!(test_json["data"]["installation_account"], "five-zombie");

    handle.join().unwrap();
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].path, "/app");
    assert_eq!(reqs[1].path, "/app/installations/777001");
    assert_eq!(reqs[2].path, "/app/installations/777001/access_tokens");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn as_b_create_issue_enforces_allowlist_validation_infers_git_remote_merges_labels_and_audits()
 {
    let (db_dir, db) = open_temp_db("mcp-tool");
    let rt = ToolRuntime::new(db, 30_000);
    rt.start_queue();

    // Create a real temp git workspace with origin pointing to `five-zombie/mcp-stio`.
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-agent-support-git-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    std::fs::create_dir_all(&proj).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&proj)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "remote",
                "add",
                "origin",
                "git@github.com:five-zombie/mcp-stio.git"
            ])
            .current_dir(&proj)
            .status()
            .unwrap()
            .success()
    );

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-as-{}", std::process::id()),
                title: "MCP Studio Repo".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-as".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        agent_support::save_config(
            db.conn(),
            &rt.master_key.key,
            &AgentSupportConfigInput {
                enabled: true,
                provider: "github_app".into(),
                app_id: "99001".into(),
                installation_id: "777001".into(),
                private_key_pem: Some(TEST_PRIVATE_PEM.into()),
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into()],
                default_labels: vec!["agent-report".into(), "triage".into()],
            },
            1_000,
        )
        .unwrap();
        ws.id
    };

    // Verify tool registration, schema, and required scope.
    assert_eq!(
        crate::auth::required_scope("agent_support.create_issue"),
        "gh:write"
    );
    let listed = crate::tools::tools_list_json_filtered(&rt, &ws_id, &["gh:write".to_string()]);
    let tool_entry = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "agent_support.create_issue")
        .expect("agent_support.create_issue must appear under gh:write scope");
    assert_eq!(
        tool_entry["inputSchema"]["required"],
        json!(["session_id", "agent_name", "agent_model", "title", "body"])
    );

    // Expect 3 mock HTTP requests total: 1 installation token exchange + 2 issue creations (token reused from cache!).
    let MockGitHubServer {
        base_url: mock_base,
        recorded,
        token_calls,
        handle,
    } = spawn_mock_github_server(3);
    *mcp_studio_core::lock(&rt.github_api_test_endpoint) = Some((mock_base, dev_policy()));

    // 1. Disallowed repo is rejected before any network call.
    let denied = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "other-org/not-allowed",
                    "title": "Blocked issue",
                    "body": "Should never leave server."
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.code, "repo_not_allowed");

    // 2. Empty/oversized fields rejected.
    let bad_empty = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "   ",
                    "agent_model": "Gemini 4 Neon",
                    "title": "Valid title",
                    "body": "Valid body"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_empty.code, "invalid_params");

    let bad_size = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "title": "x".repeat(300),
                    "body": "Valid body"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_size.code, "invalid_params");

    // 3. Explicit allowlisted repo succeeds: merges labels, appends attribution, uses Installation Token.
    let created = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "repo": "five-zombie/mcp-stio",
                    "title": "Go preflight false positive",
                    "body": "Steps to reproduce the parser error.",
                    "labels": ["bug", "Triage"]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["issue_number"], 42);
    assert_eq!(
        created["html_url"],
        "https://github.com/five-zombie/mcp-stio/issues/42"
    );
    assert_eq!(created["author_login"], "mcp-studio-bot[bot]");
    assert_eq!(created["labels"], json!(["agent-report", "triage", "bug"]));

    // 4. Omitting `repo` infers `five-zombie/mcp-stio` from workspace git remote origin and reuses cached token!
    let inferred = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "agent_support.create_issue",
                "arguments": {
                    "agent_name": "Antigravity",
                    "agent_model": "Gemini 4 Neon",
                    "title": "Inferred repo report",
                    "body": "Repo omitted; inferred from git remote origin."
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(inferred["repo"], "five-zombie/mcp-stio");
    assert_eq!(inferred["issue_number"], 42);

    handle.join().unwrap();
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        1,
        "installation token must be reused from cache across consecutive create_issue calls"
    );

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].path, "/app/installations/777001/access_tokens");
    assert_eq!(reqs[1].path, "/repos/five-zombie/mcp-stio/issues");
    assert_eq!(
        reqs[1].auth.as_deref(),
        Some("Bearer ghs_mock_install_token_1")
    );
    let sent_payload: Value = serde_json::from_str(&reqs[1].body).unwrap();
    assert_eq!(sent_payload["title"], "Go preflight false positive");
    assert_eq!(
        sent_payload["labels"],
        json!(["agent-report", "triage", "bug"])
    );
    let sent_body = sent_payload["body"].as_str().unwrap();
    assert!(sent_body.contains("Steps to reproduce the parser error."));
    assert!(sent_body.contains("- **Agent Name:** Antigravity"));
    assert!(sent_body.contains("- **Agent Model:** Gemini 4 Neon"));
    assert!(sent_body.contains("- **Workspace:** MCP Studio Repo"));
    assert!(sent_body.contains("- **Timestamp:** "));

    // 5. Verify audit_log captured issue creation without leaking token or private key.
    {
        let db = mcp_studio_core::lock(&rt.db);
        let (action, target_id, meta): (String, String, String) = db
            .conn()
            .query_row(
                "SELECT action, target_id, metadata_json
                   FROM audit_log
                  WHERE workspace_id = ?1 AND action = 'agent_support.create_issue'
                  ORDER BY created_at DESC LIMIT 1",
                rusqlite::params![ws_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(action, "agent_support.create_issue");
        assert_eq!(target_id, "five-zombie/mcp-stio#42");
        assert!(meta.contains("\"issue_number\":42"));
        assert!(meta.contains("mcp-studio-bot[bot]"));
        assert!(!meta.contains("ghs_mock_install_token"));
        assert!(!meta.contains("BEGIN PRIVATE KEY"));
    }

    let _ = std::fs::remove_dir_all(&proj);
    let _ = std::fs::remove_dir_all(&db_dir);
}
