use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::*;
use crate::config::Config;
use crate::control;
use crate::http::{self, SharedState};
use crate::logging::Logger;
use crate::tools::ToolRuntime;

const CP_HOST: &str = "127.0.0.1:8787";

fn setup_state() -> (std::path::PathBuf, SharedState, String, String) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f4d-{}-{n}-{}",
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
    let rt = ToolRuntime::new(db, 60_000);
    rt.start_queue();
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(Level::Info));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    let h = accounts::hash_password("strong-pass-2026").unwrap();
    let (tok, csrf) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
        let t = accounts::new_token();
        let c = accounts::new_token();
        let th = accounts::token_hash(&t);
        let ch = accounts::token_hash(&c);
        accounts::insert_session(
            db.conn(),
            &accounts::NewSession {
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
        (t, c)
    };
    (dir, state, format!("mcp_studio_session={tok}"), csrf)
}

async fn read_json(res: Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn secret_redaction_in_audit_and_ring_log() {
    let mut v = json!({
        "user": "admin",
        "password": "plain-password",
        "nested": {
            "client_secret": "s3cr3t",
            "authorization": "Bearer xyz",
            "safe": "ok"
        }
    });
    redact_json_value(&mut v);
    assert_eq!(v["user"], "admin");
    assert_eq!(v["password"], "[REDACTED]");
    assert_eq!(v["nested"]["client_secret"], "[REDACTED]");
    assert_eq!(v["nested"]["authorization"], "[REDACTED]");
    assert_eq!(v["nested"]["safe"], "ok");

    let logger = Logger::new(Level::Info);
    logger.info(
        "test log",
        &[
            crate::logging::field("workspace", "dev"),
            crate::logging::field("setup_token", "secret-123"),
        ],
    );
    let logs = logger.recent(Some(Level::Info), 5);
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].fields[0], ("workspace".into(), "dev".into()));
    assert_eq!(
        logs[0].fields[1],
        ("setup_token".into(), "[REDACTED]".into())
    );
}

#[tokio::test]
async fn f4d_metrics_queue_tools_logs_audit_sse_cancel_and_tui() {
    let (dir, state, cookie, csrf) = setup_state();
    let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;

    // Run one tool call so metrics + queue get populated
    let obs_sid = "66666666-1111-4222-8333-444444444444";
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            ws_id,
            obs_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-obs"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            db.conn(),
            ws_id,
            obs_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }
    let _ = state
        .runtime
        .call_in_workspace_with_session(
            ws_id,
            "agent-obs",
            Some(obs_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Monitor Metrics",
                    "knowledge_refs": [".knowledges/plan.md"]
                }
            }),
        )
        .await
        .unwrap();

    // Insert 2 audit entries (one carries a secret field to test redaction) + 1 queued operation
    let queued_op_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        accounts::insert_audit(
            db.conn(),
            "user",
            Some("1"),
            "test.action_a",
            Some("workspace"),
            Some(ws_id),
            Some("127.0.0.1"),
            r#"{"token":"mcs_secret_raw","note":"safe"}"#,
            1000,
        )
        .unwrap();
        accounts::insert_audit(
            db.conn(),
            "user",
            Some("1"),
            "test.action_b",
            Some("workspace"),
            Some(ws_id),
            Some("127.0.0.1"),
            r#"{"ok":true}"#,
            2000,
        )
        .unwrap();
        operations::enqueue(db.conn(), Some(ws_id), "workspace.reload", 3000)
            .unwrap()
            .id
    };

    state.control.logger.set_logs_dir(dir.join("logs"));
    state.control.logger.warn(
        "test warning",
        &[
            crate::logging::field("workspace_id", ws_id),
            crate::logging::field("api_key", "super-secret"),
        ],
    );
    state.control.logger.warn(
        "other workspace warning",
        &[crate::logging::field("workspace_id", "ws-other-isolated")],
    );

    let app = control::router(state.clone());

    // 1. GET metrics
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/metrics"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let m = read_json(res).await;
    assert_eq!(m["data"]["tools"]["total"], 1);
    assert_eq!(m["data"]["tools"]["succeeded"], 1);
    assert_eq!(m["data"]["queue"]["persisted_total"], 1);

    // 2. GET queue & tools & logs
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/queue"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        read_json(res).await["data"]["recent"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/tools"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!read_json(res).await["data"].as_array().unwrap().is_empty());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/logs?level=warn&limit=10"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let logs_json = read_json(res).await;
    let logs_str = logs_json.to_string();
    assert!(!logs_str.contains("super-secret"));
    assert!(logs_str.contains("[REDACTED]"));
    assert!(logs_str.contains("test warning"));
    assert!(!logs_str.contains("other workspace warning"));
    state.control.logger.flush();
    let ws_log_file = dir.join("logs").join(format!("{ws_id}.jsonl"));
    let persisted = std::fs::read_to_string(&ws_log_file).unwrap();
    assert!(persisted.contains("test warning"));
    assert!(persisted.contains("[REDACTED]"));
    assert!(!persisted.contains("super-secret"));
    assert!(!persisted.contains("other workspace warning"));

    // 3. GET audit with cursor pagination + secret redaction
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit?limit=1")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let page1 = read_json(res).await;
    assert_eq!(page1["data"].as_array().unwrap().len(), 1);
    let cursor = page1["meta"]["next_cursor"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/audit?limit=10&cursor={cursor}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let page2 = read_json(res).await;
    assert!(!page2.to_string().contains("mcs_secret_raw"));
    assert!(page2.to_string().contains("[REDACTED]"));

    // 4. DELETE /api/v1/operations/{id} cancels the queued operation
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/operations/{queued_op_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(read_json(res).await["data"]["state"], "cancelled");

    // 5. GET /api/v1/events?once=true returns an SSE text/event-stream
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/events?once=true")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/event-stream"));
    let sse_body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(sse_body.contains("event: status"));
    assert!(sse_body.contains("\"tools_total\":1"));

    // 6. Headless TUI snapshot
    let tui = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        render_tui_snapshot(&db, 5000)
    };
    assert!(tui.contains("MCP Studio Status"));
    assert!(tui.contains("dev"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f18_quotas_rate_limit_429_and_agent_token_analytics() {
    let (dir, state, cookie, csrf) = setup_state();
    let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
    let app = control::router(state.clone());

    // 1. Default quotas GET returns all zeros (unlimited)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/quotas"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let q0 = read_json(res).await;
    assert_eq!(q0["data"]["quotas"]["max_tool_calls_per_minute"], 0);

    // 2. Configure strict workspace quota: max 2 tool calls/min + token cost rates
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/workspaces/{ws_id}/quotas"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({
                        "max_tool_calls_per_minute": 2,
                        "max_execution_ms_per_hour": 0,
                        "max_buffer_bytes": 0,
                        "max_index_symbols": 0,
                        "max_daily_tokens": 100000,
                        "cost_per_1k_input_micros": 3000,
                        "cost_per_1k_output_micros": 15000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 3. Execute 2 MCP tools/call requests (allowed), 3rd hits 429 quota_exceeded + Retry-After
    let mcp_app = http::mcp_router(state.max_body).with_state(state.clone());
    let sess_id = "11111111-1111-4111-8111-111111111111";
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            ws_id,
            sess_id,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-alpha"),
            crate::mcp::PROTOCOL_VERSION,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            crate::control::now_ms(),
        )
        .unwrap();
    }
    let make_call = |id: u64| {
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-agent-id", "agent-alpha")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "ticket.list",
                        "arguments": { "session_id": sess_id }
                    }
                })
                .to_string(),
            ))
            .unwrap()
    };

    let r1 = mcp_app.clone().oneshot(make_call(1)).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let r2 = mcp_app.clone().oneshot(make_call(2)).await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let r3 = mcp_app.clone().oneshot(make_call(3)).await.unwrap();
    assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r3.headers().contains_key("retry-after"));
    let err3 = read_json(r3).await;
    assert_eq!(err3["error"]["data"]["code"], "quota_exceeded");
    assert_eq!(err3["error"]["data"]["resource"], "tool_calls_per_minute");

    // 4. GET /api/v1/workspaces/{id}/metrics reports quota_exceeded=1 and agent/session token analytics
    let mres = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/metrics"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mres.status(), StatusCode::OK);
    let mj = read_json(mres).await;
    assert_eq!(mj["data"]["failures"]["quota_exceeded"], 1);
    assert_eq!(mj["data"]["quotas"]["max_tool_calls_per_minute"], 2);
    assert_eq!(mj["data"]["token_analytics"]["totals"]["tool_calls"], 2);
    assert!(
        mj["data"]["token_analytics"]["totals"]["total_tokens"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        mj["data"]["token_analytics"]["totals"]["estimated_cost_micros"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    let by_agent = mj["data"]["token_analytics"]["by_agent"]
        .as_array()
        .unwrap();
    assert_eq!(by_agent.len(), 1);
    assert_eq!(by_agent[0]["agent_id"], "agent-alpha");
    assert_eq!(by_agent[0]["tool_calls"], 2);

    let by_session = mj["data"]["token_analytics"]["by_session"]
        .as_array()
        .unwrap();
    assert_eq!(by_session.len(), 1);
    assert_eq!(by_session[0]["session_key"], sess_id);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f18_prometheus_metrics_and_hmac_webhook_crud_retry_ssrf() {
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;

    let (dir, state, cookie, csrf) = setup_state();
    let ws_id = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
    let app = control::router(state.clone());

    // 1. Scrape GET /api/v1/metrics/prometheus
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/metrics/prometheus")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/plain; version=0.0.4"), "{ct}");
    let prom_text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(prom_text.contains("mcp_studio_workspaces_total 1"));
    assert!(prom_text.contains("mcp_studio_workspace_tool_calls_total{workspace=\"dev\"}"));
    assert!(prom_text.contains("mcp_studio_workspace_quota_exceeded_total{workspace=\"dev\"}"));
    assert!(prom_text.contains("mcp_studio_workspace_tokens_total{workspace=\"dev\"}"));

    // 2. Under default SSRF policy, creating a loopback/metadata webhook is blocked (422 unsafe_webhook_url)
    let loopback_url = format!("http://{}:9999/hook", Ipv4Addr::LOCALHOST);
    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/webhooks")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({
                        "workspace_id": ws_id,
                        "url": loopback_url,
                        "events": ["quota.exceeded"],
                        "secret": "wh-secret-top-99"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(read_json(bad).await["error"]["code"], "unsafe_webhook_url");

    // 3. Enable private dev SSRF policy & spawn mock receiver (503 first, then 200)
    state.runtime.set_allow_private_dev(true);
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let _mock = std::thread::spawn(move || {
        for i in 0..2 {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let mut data = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_text = String::from_utf8_lossy(&data[..pos]);
                    let content_len: usize = hdr_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if data.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&data).into_owned());
            let resp = if i == 0 {
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let hook_url = format!("http://{addr}/events");
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/webhooks")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({
                        "workspace_id": ws_id,
                        "url": hook_url,
                        "events": ["quota.exceeded", "ticket.frozen"],
                        "secret": "wh-secret-top-99"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_j = read_json(created).await;
    let wh_id = created_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created_j["data"]["has_secret"], true);
    assert!(!created_j.to_string().contains("wh-secret-top-99"));

    // 4. GET /api/v1/webhooks lists webhook without secret plaintext
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/webhooks?workspace_id={ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_j = read_json(list_res).await;
    assert_eq!(list_j["data"].as_array().unwrap().len(), 1);
    assert!(!list_j.to_string().contains("wh-secret-top-99"));

    // 5. POST /api/v1/webhooks/{id}/test succeeds on attempt 2 with valid HMAC-SHA256 signature
    let test_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/webhooks/{wh_id}/test"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(test_res.status(), StatusCode::OK);
    let test_j = read_json(test_res).await;
    assert_eq!(test_j["data"]["ok"], true);
    assert_eq!(test_j["data"]["http_status"], 200);
    assert_eq!(test_j["data"]["attempts"], 2);

    let raw_req = rx.recv().unwrap();
    let (_hdrs, body_part) = raw_req.split_once("\r\n\r\n").unwrap();
    let expected_sig = format!(
        "sha256={}",
        crate::outbound::hmac_sha256_hex(b"wh-secret-top-99", body_part.as_bytes())
    );
    assert!(
        raw_req.to_ascii_lowercase().contains(&format!(
            "x-mcp-studio-signature-256: {}",
            expected_sig.to_ascii_lowercase()
        )),
        "{raw_req}"
    );

    // 5b. Fail-closed: corrupting encrypted secret ciphertext blocks unsigned test delivery (500 secret_decrypt_failed)
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
                .execute(
                    "UPDATE secrets SET ciphertext = X'DEADBEEF' WHERE owner_type = 'webhook' AND owner_id = ?1",
                    rusqlite::params![&wh_id],
                )
                .unwrap();
    }
    let corrupt_test_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/webhooks/{wh_id}/test"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(corrupt_test_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        read_json(corrupt_test_res).await["error"]["code"],
        "secret_decrypt_failed"
    );

    // 6. DELETE /api/v1/webhooks/{id} removes webhook + encrypted secret atomically
    let del_res = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/webhooks/{wh_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn aud_p2_01_webhook_dispatcher_tracks_drains_and_rejects_after_shutdown() {
    let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    let dispatcher = WebhookDispatcher::new(2);
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    for idx in 0..3 {
        let done_c = done.clone();
        let accepted = dispatcher.spawn_tracked(&logger, &format!("wh-{idx}"), async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            done_c.fetch_add(1, Ordering::SeqCst);
        });
        assert!(accepted);
    }

    let report = dispatcher
        .drain(std::time::Duration::from_secs(2), &logger)
        .await;
    assert_eq!(report.completed, 3);
    assert_eq!(report.timed_out, 0);
    assert_eq!(report.failed, 0);
    assert_eq!(done.load(Ordering::SeqCst), 3);

    // New dispatches after shutdown must be rejected without spawning.
    let late = dispatcher.spawn_tracked(&logger, "wh-late", async {});
    assert!(!late);

    // Straggler exceeding drain timeout is aborted cleanly and counted.
    let dispatcher2 = WebhookDispatcher::new(1);
    assert!(dispatcher2.spawn_tracked(&logger, "wh-slow", async {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }));
    let report2 = dispatcher2
        .drain(std::time::Duration::from_millis(25), &logger)
        .await;
    assert_eq!(report2.completed, 0);
    assert_eq!(report2.timed_out, 1);
}

#[tokio::test]
async fn live_sse_stream_deduplicates_unchanged_ticks_and_tracks_subscribers() {
    let (dir, state, _cookie, _csrf) = setup_state();
    assert!(!state.control.has_live_subscribers());

    let event_rx = state.control.subscribe_events();
    assert!(state.control.has_live_subscribers());

    let start = tokio::time::Instant::now() + Duration::from_millis(20);
    let mut interval = tokio::time::interval_at(start, Duration::from_millis(20));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut stream = LiveEventsStream {
        state: state.clone(),
        once: false,
        sent_initial: false,
        event_rx_closed: false,
        last_fingerprint: None,
        catchup_events: std::collections::VecDeque::new(),
        event_rx,
        interval: Box::pin(interval),
    };

    // 1. Initial poll returns the `status` snapshot immediately.
    let first = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await;
    assert!(first.is_some());
    assert!(stream.last_fingerprint.is_some());

    // 2. While state is unchanged, periodic ticks are skipped (no duplicate `metric` frames).
    let idle = tokio::time::timeout(
        Duration::from_millis(75),
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
    )
    .await;
    assert!(
        idle.is_err(),
        "unchanged periodic ticks must be deduplicated"
    );

    // 3. Once metrics change, the next periodic tick emits a `metric` frame.
    state
        .runtime
        .metrics
        .tools_total
        .fetch_add(1, Ordering::Relaxed);
    let changed = tokio::time::timeout(
        Duration::from_millis(120),
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
    )
    .await;
    assert!(changed.is_ok(), "metric change must emit a new SSE frame");

    // 4. Dropping the stream closes its receiver and updates has_live_subscribers().
    drop(stream);
    assert!(!state.control.has_live_subscribers());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn live_sse_attaches_event_id_only_for_governance_events_with_cursor() {
    let (dir, state, _cookie, _csrf) = setup_state();
    let event_rx = state.control.subscribe_events();
    let start = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut interval = tokio::time::interval_at(start, Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let stream = LiveEventsStream {
        state: state.clone(),
        once: false,
        sent_initial: true,
        event_rx_closed: false,
        last_fingerprint: None,
        catchup_events: std::collections::VecDeque::new(),
        event_rx,
        interval: Box::pin(interval),
    };
    let mut body = Sse::new(stream).into_response().into_body();

    state.control.publish_event(
        "dispute.opened",
        json!({
            "event": "dispute.opened",
            "event_id": "a_live_cursor_1",
            "workspace_id": "ws-dev-0001"
        })
        .to_string(),
    );
    state.control.publish_event(
        "workspace.log",
        json!({
            "event_id": "a_should_not_attach",
            "workspace_id": "ws-dev-0001"
        })
        .to_string(),
    );
    state.control.publish_event(
        "ticket.updated",
        json!({
            "event": "dispute.resolved",
            "event_id": "a_should_not_attach_ticket",
            "workspace_id": "ws-dev-0001"
        })
        .to_string(),
    );
    state.control.publish_event(
        "claim.rejected",
        json!({
            "event": "claim.rejected",
            "event_id": "a_live_cursor_2",
            "workspace_id": "ws-dev-0001"
        })
        .to_string(),
    );

    let f1 = tokio::time::timeout(Duration::from_secs(1), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s1 = String::from_utf8(f1.into_data().unwrap().to_vec()).unwrap();
    assert!(
        s1.contains("event:dispute.opened") || s1.contains("event: dispute.opened"),
        "{s1}"
    );
    assert!(
        s1.contains("id:a_live_cursor_1") || s1.contains("id: a_live_cursor_1"),
        "{s1}"
    );

    let f2 = tokio::time::timeout(Duration::from_secs(1), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s2 = String::from_utf8(f2.into_data().unwrap().to_vec()).unwrap();
    assert!(s2.contains("workspace.log"), "{s2}");
    assert!(
        !s2.contains("id:"),
        "non-governance event must not attach id: {s2}"
    );

    let f3 = tokio::time::timeout(Duration::from_secs(1), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s3 = String::from_utf8(f3.into_data().unwrap().to_vec()).unwrap();
    assert!(s3.contains("ticket.updated"), "{s3}");
    assert!(
        !s3.contains("id:"),
        "ticket.updated must not attach id: {s3}"
    );

    let f4 = tokio::time::timeout(Duration::from_secs(1), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s4 = String::from_utf8(f4.into_data().unwrap().to_vec()).unwrap();
    assert!(s4.contains("claim.rejected"), "{s4}");
    assert!(
        s4.contains("id:a_live_cursor_2") || s4.contains("id: a_live_cursor_2"),
        "{s4}"
    );

    state.control.publish_event(
        "ticket.emergency",
        json!({
            "workspace_id": "ws-dev-0001",
            "ticket_id": "t-emg-live",
            "event_id": "a_live_cursor_emg",
        })
        .to_string(),
    );
    let f5 = tokio::time::timeout(Duration::from_secs(1), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s5 = String::from_utf8(f5.into_data().unwrap().to_vec()).unwrap();
    assert!(
        s5.contains("event:ticket.emergency") || s5.contains("event: ticket.emergency"),
        "{s5}"
    );
    assert!(
        s5.contains("id:a_live_cursor_emg") || s5.contains("id: a_live_cursor_emg"),
        "{s5}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_sh_6_ticket_emergency_sse_catchup_with_last_seen_id_and_header() {
    let (dir, state, cookie, _csrf) = setup_state();
    let app = control::router(state.clone());
    let ws_a = "ws-dev-0001".to_string();
    let now = now_ms();

    let (ws_b, t1, t2, t_other) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_b = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "tsh6-emg-ws-b".into(),
                title: "TSH6 Emergency WS B".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "tsh6-b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
        .id;

        let mk_due = |ws: &str, title: &str| -> String {
            let t = mcp_studio_storage::tickets::create_ticket(
                conn.conn(),
                ws,
                title,
                "",
                "[]",
                None,
                now,
            )
            .unwrap();
            conn.conn()
                .execute(
                    "UPDATE tickets
                        SET state = 'requested',
                            request_urgency = 'emergency',
                            created_by_session_id = 's-creator',
                            emergency_at = ?1
                      WHERE workspace_id = ?2 AND id = ?3",
                    rusqlite::params![now + 1, ws, t.id],
                )
                .unwrap();
            t.id
        };

        let t1 = mk_due(&ws_a, "Emergency Alpha");
        let escalated_1 =
            mcp_studio_storage::tickets::escalate_due_emergency_requests(conn.conn(), now + 10)
                .unwrap();
        assert_eq!(escalated_1.len(), 1);

        let t2 = mk_due(&ws_a, "Emergency Beta");
        let t_other = mk_due(&ws_b, "Emergency Other WS");
        let escalated_2 =
            mcp_studio_storage::tickets::escalate_due_emergency_requests(conn.conn(), now + 20)
                .unwrap();
        assert_eq!(escalated_2.len(), 2);

        (ws_b, t1, t2, t_other)
    };

    let id1 =
        crate::disputes_api::governance_event_id_for(&state, &ws_a, "ticket.emergency", Some(&t1))
            .expect("event_id for t1");
    let id2 =
        crate::disputes_api::governance_event_id_for(&state, &ws_a, "ticket.emergency", Some(&t2))
            .expect("event_id for t2");
    let id_other = crate::disputes_api::governance_event_id_for(
        &state,
        &ws_b,
        "ticket.emergency",
        Some(&t_other),
    )
    .expect("event_id for t_other");

    // 1. since_ts=0 replays both ws_a emergency events with matching SSE `id:` cursors.
    let res_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/events?once=true&workspace_id={ws_a}&since_ts=0"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_all.status(), StatusCode::OK);
    let body_all = String::from_utf8(
        res_all
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_all.contains("event: ticket.emergency"), "{body_all}");
    assert!(body_all.contains(&format!("id: {id1}")), "{body_all}");
    assert!(body_all.contains(&format!("id: {id2}")), "{body_all}");
    assert!(!body_all.contains(&format!("id: {id_other}")), "{body_all}");

    // 2. Catch-up via `last_seen_id` query parameter skips id1 and replays only id2.
    let res_q = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/events?once=true&workspace_id={ws_a}&last_seen_id={id1}"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_q.status(), StatusCode::OK);
    let body_q = String::from_utf8(
        res_q
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_q.contains("event: ticket.emergency"), "{body_q}");
    assert!(!body_q.contains(&format!("id: {id1}")), "{body_q}");
    assert!(body_q.contains(&format!("id: {id2}")), "{body_q}");
    assert!(!body_q.contains(&format!("id: {id_other}")), "{body_q}");

    // 3. Catch-up via `Last-Event-ID` header skips id1 and replays only id2.
    let res_hdr = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/events?once=true&workspace_id={ws_a}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("last-event-id", &id1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_hdr.status(), StatusCode::OK);
    let body_hdr = String::from_utf8(
        res_hdr
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body_hdr.contains("event: ticket.emergency"), "{body_hdr}");
    assert!(!body_hdr.contains(&format!("id: {id1}")), "{body_hdr}");
    assert!(body_hdr.contains(&format!("id: {id2}")), "{body_hdr}");
    assert!(!body_hdr.contains(&format!("id: {id_other}")), "{body_hdr}");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn aud_t5_06_webhook_dispatcher_sheds_when_tracked_capacity_reached() {
    let dispatcher = WebhookDispatcher::new(2);
    let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    let (tx, rx) = tokio::sync::watch::channel(false);

    for i in 0..MAX_TRACKED_WEBHOOK_TASKS {
        let mut r = rx.clone();
        assert!(
            dispatcher.spawn_tracked(&logger, "test.cap", async move {
                let _ = r.wait_for(|done| *done).await;
            }),
            "task {i} below cap must be accepted"
        );
    }

    // At capacity: additional dispatch must be shed cleanly (returns false).
    assert!(
        !dispatcher.spawn_tracked(&logger, "test.overflow", async {}),
        "dispatch above MAX_TRACKED_WEBHOOK_TASKS must be shed"
    );

    let _ = tx.send(true);
    let report = dispatcher.drain(Duration::from_secs(2), &logger).await;
    assert_eq!(report.timed_out, 0);
    assert_eq!(report.failed, 0);
    assert_eq!(report.completed, MAX_TRACKED_WEBHOOK_TASKS);
}

#[tokio::test]
async fn t29_5_end_to_end_pressure_cycle_prometheus_and_healthz() {
    use mcp_studio_core::resources::{
        ClaimPriority, DEFAULT_MIN_RAM_FLOOR_BYTES, HostMetricsSnapshot, PressureLevel,
    };

    const MIB: u64 = 1024 * 1024;
    let (dir, state, cookie, _csrf) = setup_state();
    let app = control::router(state.clone());

    let healthy = HostMetricsSnapshot {
        mem_total_bytes: 16_000 * MIB,
        mem_available_bytes: 8_000 * MIB,
        self_rss_bytes: 40 * MIB,
        cgroup_limit_bytes: Some(256 * MIB),
        psi_mem_some10: Some(0.0),
        psi_mem_full10: Some(0.0),
        psi_cpu_some10: Some(0.0),
        cpu_cores: 8,
    };
    let mut t = 10_000i64;
    // L0 Normal
    let o0 = state.runtime.governor.update_host_metrics(healthy, t);
    assert_eq!(o0.current_level, PressureLevel::Normal);
    assert_eq!(o0.snapshot.soft_ceiling_bytes, (256 * MIB * 75) / 100);
    assert_eq!(o0.snapshot.hard_ceiling_bytes, (256 * MIB * 80) / 100);
    assert_eq!(o0.snapshot.floor_bytes, DEFAULT_MIN_RAM_FLOOR_BYTES);

    // L0 -> L1 Tight (2 ticks)
    let mut tight = healthy;
    tight.psi_mem_some10 = Some(8.0);
    t += 2_000;
    state.runtime.governor.update_host_metrics(tight, t);
    t += 2_000;
    let o1 = state.runtime.governor.update_host_metrics(tight, t);
    assert_eq!(o1.current_level, PressureLevel::Tight);

    // L1 -> L2 Contention (2 ticks)
    let mut contention = healthy;
    contention.psi_mem_some10 = Some(25.0);
    t += 2_000;
    state.runtime.governor.update_host_metrics(contention, t);
    t += 2_000;
    let o2 = state.runtime.governor.update_host_metrics(contention, t);
    assert_eq!(o2.current_level, PressureLevel::Contention);

    // L2 -> L3 Critical (1 tick immediate)
    let mut critical = healthy;
    critical.psi_mem_full10 = Some(20.0);
    t += 2_000;
    let o3 = state.runtime.governor.update_host_metrics(critical, t);
    assert_eq!(o3.current_level, PressureLevel::Critical);
    assert_eq!(o3.snapshot.floor_bytes, DEFAULT_MIN_RAM_FLOOR_BYTES);
    assert_eq!(
        o3.snapshot.effective_budget_bytes,
        DEFAULT_MIN_RAM_FLOOR_BYTES
    );
    assert_eq!(state.runtime.effective_worker_limit(), 2);

    // Trigger one reclaim event & one background shed rejection so counters > 0.
    let _freed = state.runtime.reclaim_for_pressure(0, t);
    state.runtime.governor.budget().record_reclaim_event();
    assert!(
        state
            .runtime
            .claim_memory(4096, ClaimPriority::Background)
            .await
            .is_err()
    );

    // Verify /api/v1/metrics/prometheus exposes all resource governor metrics cleanly.
    let prom_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/metrics/prometheus")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_res.status(), StatusCode::OK);
    let prom_body = String::from_utf8(
        prom_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for expected in [
        "mcp_studio_resource_pressure_level 3",
        "mcp_studio_memory_rss_bytes ",
        "mcp_studio_memory_soft_ceiling_bytes ",
        "mcp_studio_memory_hard_ceiling_bytes ",
        "mcp_studio_memory_floor_bytes 33554432",
        "mcp_studio_memory_budget_effective_bytes 33554432",
        "mcp_studio_memory_claimed_bytes 0",
        "mcp_studio_worker_concurrency_effective 2",
        "mcp_studio_memory_reclaim_events_total 1",
        "mcp_studio_memory_claim_retries_total ",
        "mcp_studio_memory_claim_rejected_total 1",
        "mcp_studio_logger_dropped_logs_total 0",
        "mcp_studio_trace_dropped_total 0",
    ] {
        assert!(
            prom_body.contains(expected),
            "missing Prometheus metric '{expected}' in:\n{prom_body}"
        );
    }

    // Verify /healthz includes the resources summary object.
    let hz_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(header::HOST, CP_HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz_res.status(), StatusCode::OK);
    let hz_json: Value =
        serde_json::from_slice(&hz_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(hz_json["resources"]["pressure_level"], "critical");
    assert_eq!(hz_json["resources"]["pressure_level_code"], 3);
    assert_eq!(
        hz_json["resources"]["floor_bytes"],
        DEFAULT_MIN_RAM_FLOOR_BYTES
    );
    assert_eq!(hz_json["resources"]["effective_workers"], 2);

    // Full 30s hysteresis recovery: Critical -> Contention -> Tight -> Normal.
    for expected_lvl in [
        PressureLevel::Contention,
        PressureLevel::Tight,
        PressureLevel::Normal,
    ] {
        t += 2_000;
        state.runtime.governor.update_host_metrics(healthy, t);
        t += 30_000;
        let rec = state.runtime.governor.update_host_metrics(healthy, t);
        assert_eq!(rec.current_level, expected_lvl);
    }

    std::fs::remove_dir_all(&dir).ok();
}
