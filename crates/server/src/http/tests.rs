use super::*;
use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use rusqlite::params;
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:9845";

fn seed_test_session(state: &AppState, sid: &str) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    mcp_studio_storage::mcp_sessions::upsert_session(
        conn.conn(),
        auth::default_workspace(),
        sid,
        mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
        Some(&format!("session:{sid}")),
        mcp::PROTOCOL_VERSION,
        mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
        now_ms(),
    )
    .unwrap();
}

fn bearer_state(scopes: &[&str]) -> (SharedState, String) {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-http-{}-{}",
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
    let runtime = crate::tools::ToolRuntime::new(db, 60_000);
    let cfg = crate::config::Config::default();
    let state = build_state(
        &cfg,
        &dir.to_string_lossy(),
        runtime.clone(),
        None,
        Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
    );
    let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    let token = {
        let conn = mcp_studio_core::lock(&runtime.db);
        conn.conn()
            .execute(
                "UPDATE workspaces SET auth_mode = 'bearer' WHERE id = ?1",
                params![auth::default_workspace()],
            )
            .unwrap();
        mcp_studio_storage::auth::create_token(
            conn.conn(),
            auth::default_workspace(),
            &scopes,
            None,
            1,
            &runtime.token_pepper,
        )
        .unwrap()
        .plaintext
    };
    (state, token)
}

fn request(
    method: Method,
    path: &str,
    token: Option<&str>,
    session: Option<&str>,
) -> Request<Body> {
    let body = if method == Method::POST {
        Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
    } else {
        Body::empty()
    };
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    if let Some(s) = session {
        b = b.header(mcp::SESSION_HEADER, s);
    }
    b.body(body).unwrap()
}

fn initialize_body() -> Body {
    Body::from(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    )
}

async fn json_body(res: Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn mcp_without_token_401_with_www_authenticate() {
    let (state, _token) = bearer_state(&["tools:read"]);
    let app = mcp_router(state.max_body).with_state(state);
    let r = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(initialize_body())
        .unwrap();
    let res = app.oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let ch = res
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(ch.starts_with("Bearer realm="), "{ch}");
    let j = json_body(res).await;
    assert_eq!(j["error"]["code"], -32001);
}

#[tokio::test]
async fn mcp_with_token_initialize_then_filtered_tools_list() {
    let (state, token) = bearer_state(&["tools:read"]);
    let app = mcp_router(state.max_body).with_state(state);

    // initialize with a token → 200 + session
    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let sid = res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    // tools/list with session+token → 200, filtered to the tickets:read scope?
    // The token only has tools:read → ticket tools (need tickets:*) are filtered out.
    let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let r = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header(mcp::SESSION_HEADER, &sid)
        .body(body)
        .unwrap();
    let res = app.oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let j = json_body(res).await;
    let tools = j["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(
        !names.contains(&"group.tickets"),
        "token tools:read must not see group.tickets: {names:?}"
    );
    assert!(names.contains(&"group.jobs"));
    let job_actions: Vec<&str> = tools
        .iter()
        .find(|t| t["name"] == "group.jobs")
        .unwrap()["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !job_actions.contains(&"job.start") && !job_actions.contains(&"job.cancel"),
        "token tools:read must not see mutation job actions: {job_actions:?}"
    );
    assert!(job_actions.contains(&"job.status"));
    assert!(job_actions.contains(&"job.wait"));
    assert!(job_actions.contains(&"job.list"));
}

#[tokio::test]
async fn mcp_token_insufficient_scope_403() {
    // token without the tools:read scope → tools/list rejected 403
    let (state, token) = bearer_state(&["tickets:read"]);
    let app = mcp_router(state.max_body).with_state(state);
    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    let sid = res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let r = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header(mcp::SESSION_HEADER, &sid)
        .body(body)
        .unwrap();
    let res = app.oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mcp_session_bound_to_other_token_rejected() {
    let (state, token) = bearer_state(&["tools:read"]);
    let app = mcp_router(state.max_body).with_state(state);
    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    let sid = res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    // valid session but no token → 401 (auth first, before the session)
    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", None, Some(&sid)))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_require_headers_and_response_headers_enforced() {
    let (state, token) = bearer_state(&["tools:read"]);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::set_headers(
            db.conn(),
            auth::default_workspace(),
            Some(r#"{"X-Studio-Ws":"dev"}"#),
            Some(r#"["X-Client-Key"]"#),
            10,
        )
        .unwrap();
    }
    let app = mcp_router(state.max_body).with_state(state);

    // Without the required header → 400 + still carries the workspace response header
    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.headers()
            .get("x-studio-ws")
            .and_then(|v| v.to_str().ok()),
        Some("dev")
    );

    // With the required header → 200 OK
    let mut req = request(Method::POST, "/mcp", Some(&token), None);
    req.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-client-key"),
        axum::http::header::HeaderValue::from_static("ok-1"),
    );
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("x-studio-ws")
            .and_then(|v| v.to_str().ok()),
        Some("dev")
    );
}

#[tokio::test]
async fn f9_job_cmd_scope_and_operator_notes_piggyback_and_ack() {
    let (state, tok_no_cmd) =
        bearer_state(&["tools:job", "tools:read", "tickets:read", "tickets:write"]);
    state.runtime.start_queue();

    // Create a second token that explicitly includes `cmd:echo`.
    let tok_with_cmd = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::create_token(
            conn.conn(),
            auth::default_workspace(),
            &[
                "tools:job".into(),
                "cmd:echo".into(),
                "tools:read".into(),
                "tickets:read".into(),
                "tickets:write".into(),
            ],
            None,
            1,
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext
    };

    let app = mcp_router(state.max_body).with_state(state.clone());

    // Helper to initialize an MCP session for a token
    async fn init_session(app: &Router, tok: &str) -> String {
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(tok), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        res.headers()
            .get(mcp::SESSION_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    let sid_no_cmd = init_session(&app, &tok_no_cmd).await;
    let sid_with_cmd = init_session(&app, &tok_with_cmd).await;

    // 1. Token with `tools:job` but WITHOUT `cmd:echo` is denied 403 on job.start(echo)
    let call_no_cmd = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {tok_no_cmd}"))
        .header(mcp::SESSION_HEADER, &sid_no_cmd)
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "job.start",
                    "arguments": { "session_id": null, "program": "echo", "args": ["hi"] }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(call_no_cmd).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 2. Forbidden shell `sh` is denied 403 policy_denied even with tools:job
    let call_sh = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {tok_with_cmd}"))
        .header(mcp::SESSION_HEADER, &sid_with_cmd)
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "job.start",
                    "arguments": { "session_id": null, "program": "sh", "args": ["-c", "id"] }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(call_sh).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 3. Token with `tools:job` + `cmd:echo` succeeds on job.start(echo)
    let call_ok = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {tok_with_cmd}"))
        .header(mcp::SESSION_HEADER, &sid_with_cmd)
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "job.start",
                    "arguments": { "session_id": null, "program": "echo", "args": ["ok-cmd"] }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(call_ok).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 4. Operator note piggybacked in `_operator_notes`, then auto-acked on `ticket.read`
    let tid = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t = mcp_studio_storage::tickets::create_ticket_with_refs(
            conn.conn(),
            auth::default_workspace(),
            "Scoped task",
            "desc",
            r#"["src/lib.rs"]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            10,
        )
        .unwrap();
        mcp_studio_storage::tickets::add_ticket_note(
            conn.conn(),
            auth::default_workspace(),
            &t.id,
            "operator",
            mcp_studio_core::tickets::NoteCategory::EarlyAction,
            "Narrow the scope to auth.rs",
            11,
        )
        .unwrap();
        t.id
    };

    let list_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {tok_with_cmd}"))
        .header(mcp::SESSION_HEADER, &sid_with_cmd)
        .header("x-agent-id", "agent-piggy")
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "ticket.list", "arguments": { "session_id": null } }
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let notes = body["result"]["_operator_notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["ticket_id"], tid);
    assert_eq!(notes[0]["note"], "Narrow the scope to auth.rs");

    // Call ticket.read -> auto-acks operator notes so next call has empty `_operator_notes`
    let read_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {tok_with_cmd}"))
        .header(mcp::SESSION_HEADER, &sid_with_cmd)
        .header("x-agent-id", "agent-piggy")
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "ticket.read", "arguments": { "session_id": null, "ticket_id": tid } }
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.oneshot(read_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body["result"]["_operator_notes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn t9_9_body_session_id_precedence_multi_session_alias_and_idle_reopen() {
    let (state, tok) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    state.runtime.start_queue();
    let app = mcp_router(state.max_body).with_state(state.clone());

    async fn post_mcp(
        app: &Router,
        tok: &str,
        hdr_sid: Option<&str>,
        payload: serde_json::Value,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"))
            .header("x-agent-id", "same-agent");
        if let Some(s) = hdr_sid {
            b = b.header(mcp::SESSION_HEADER, s);
        }
        let res = app
            .clone()
            .oneshot(b.body(Body::from(payload.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            sid,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    let init = |id| serde_json::json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    let (s1, h1, _) = post_mcp(&app, &tok, None, init(1)).await;
    let (s2, h2, _) = post_mcp(&app, &tok, None, init(2)).await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    let (h1, h2) = (h1.unwrap(), h2.unwrap());
    assert_ne!(h1, h2);

    // initialize alone does NOT pollute SQLite `mcp_sessions` with transport header rows
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::mcp_sessions::get_session(
                conn.conn(),
                auth::default_workspace(),
                &h1,
            )
            .unwrap()
            .is_none()
        );
    }

    // Missing `session_id` on tools/call -> rejected 400 (-32602)
    let (smiss, _, jmiss) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":30,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{}}
        }),
    )
    .await;
    assert_eq!(smiss, StatusCode::BAD_REQUEST);
    assert_eq!(jmiss["error"]["code"], -32602);

    // Passing `session_id: null` claims a fresh UUID v4 session and returns it in the response
    let (_, _, jlist) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":31,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{"session_id":null}}
        }),
    )
    .await;
    let claimed_uuid = jlist["result"]["session_id"].as_str().unwrap().to_string();
    assert!(mcp_studio_storage::mcp_sessions::is_valid_uuid(
        &claimed_uuid
    ));

    // Delegate ticket.create to `claimed_uuid` from dashboard before creating a ticket
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            auth::default_workspace(),
            &claimed_uuid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let (_, _, jc) = post_mcp(&app, &tok, Some(&h1), serde_json::json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"ticket.create","arguments":{"session_id":claimed_uuid,"title":"Scoped","scope":["src/lib.rs"],"knowledge_refs":[".knowledges/plan.md"]}}
    })).await;
    let created_payload = serde_json::from_str::<serde_json::Value>(
        jc["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    let tid = created_payload["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(jc["result"]["session_id"], claimed_uuid);

    // Reuse server-issued UUID (even across a brand new `initialize` header `h2`) -> stays same session!
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    seed_test_session(&state, uuid);
    let (_, _, jcl) = post_mcp(
        &app,
        &tok,
        Some(&h2),
        serde_json::json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"ticket.claim","arguments":{"session_id":uuid,"ticket_id":tid}}
        }),
    )
    .await;
    let cl = serde_json::from_str::<serde_json::Value>(
        jcl["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(cl["mcp_session_id"], uuid);
    assert_eq!(cl["session_id"], uuid);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rb = mcp_studio_storage::mcp_sessions::get_session(
            conn.conn(),
            auth::default_workspace(),
            uuid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rb.session_source,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID
        );
        assert_eq!(
            rb.idle_ttl_ms,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS
        );
    }

    // session.alias = "Planner" persists on `uuid` across fresh handshakes
    let (_, _, jal) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"session.alias","arguments":{"session_id":uuid,"alias":"Planner"}}
        }),
    )
    .await;
    let al = serde_json::from_str::<serde_json::Value>(
        jal["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(al["alias"], "Planner");

    // Same agent on different session `claimed_uuid` cannot release ticket owned by `uuid`
    let (_, _, jrel) = post_mcp(
        &app,
        &tok,
        Some(&h2),
        serde_json::json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"ticket.release","arguments":{"session_id":claimed_uuid,"ticket_id":tid,"reason":"hijack"}}
        }),
    )
    .await;
    assert_eq!(jrel["error"]["data"]["code"], "ticket_not_owned");

    // Invalid non-UUID body `session_id` -> 400
    let (sbad, _, _) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{"session_id":"bad-uuid"}}
        }),
    )
    .await;
    assert_eq!(sbad, StatusCode::BAD_REQUEST);

    // Idle expiry on `uuid` -> janitor reopens ticket to `open`
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn().execute(
            "UPDATE mcp_sessions SET expires_at = 1 WHERE workspace_id = ?1 AND session_key = ?2",
            params![auth::default_workspace(), uuid],
        ).unwrap();
    }
    state.runtime.run_janitor_tick(now_ms()).unwrap();
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let t = mcp_studio_storage::tickets::get_ticket(conn.conn(), auth::default_workspace(), &tid)
        .unwrap()
        .unwrap();
    assert_eq!(t.state, "open");
    assert!(t.owner_agent.is_none());
    assert!(t.mcp_session_id.is_none());
}

#[tokio::test]
async fn f10_http_batch_scope_guard_and_answer_char_truncation() {
    // Token only has `tickets:read` and `tools:read` (no `tickets:write` or `virtual:write`).
    let (state, tok) = bearer_state(&["tickets:read", "tools:read"]);
    state.runtime.set_output_budgets(8_192, 512);
    let tid = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let long_desc = "x".repeat(640);
        mcp_studio_storage::tickets::create_ticket_with_refs(
            conn.conn(),
            auth::default_workspace(),
            "Truncation test ticket",
            &long_desc,
            r#"["src/lib.rs"]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            10,
        )
        .unwrap()
        .id
    };
    state.runtime.start_queue();
    let app = mcp_router(state.max_body).with_state(state.clone());

    async fn post_mcp(
        app: &Router,
        tok: &str,
        hdr_sid: Option<&str>,
        payload: serde_json::Value,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"))
            .header("x-agent-id", "batch-agent");
        if let Some(s) = hdr_sid {
            b = b.header(mcp::SESSION_HEADER, s);
        }
        let res = app
            .clone()
            .oneshot(b.body(Body::from(payload.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            sid,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    let (_, sid, _) = post_mcp(
        &app,
        &tok,
        None,
        serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}
        }),
    )
    .await;
    let h = sid.unwrap();

    // 1. batch.exec containing `ticket.create` (requires `tickets:write`) must be denied 403 at HTTP boundary
    let (st_denied, _, j_denied) = post_mcp(
        &app,
        &tok,
        Some(&h),
        serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{
                "name":"batch.exec",
                "arguments":{
                    "session_id":null,
                    "steps":[
                        { "name": "ticket.list", "arguments": {} },
                        { "name": "ticket.create", "arguments": { "title": "blocked", "knowledge_refs": [".knowledges/x.md"] } }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(st_denied, StatusCode::FORBIDDEN);
    assert_eq!(j_denied["error"]["data"]["code"], "forbidden");

    // 2. Read-only batch.exec succeeds and respects `default_max_tool_answer_chars = 512` (min clamp)
    let (st_ok, _, j_ok) = post_mcp(
        &app,
        &tok,
        Some(&h),
        serde_json::json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{
                "name":"batch.exec",
                "arguments":{
                    "session_id":null,
                    "return_only_final": false,
                    "steps":[
                        { "name": "ticket.list", "arguments": {} },
                        { "name": "ticket.notices", "arguments": {} },
                        { "name": "ticket.read", "arguments": { "ticket_id": tid } }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(j_ok["result"]["truncated"], true);
    let text = j_ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.chars().count() <= 512);
}

#[tokio::test]
async fn mcp_notification_returns_202_empty_body_without_content_type() {
    let (state, token) = bearer_state(&["tools:read"]);
    let app = mcp_router(state.max_body).with_state(state);

    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let notif = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header(mcp::SESSION_HEADER, &sid)
        .body(Body::from(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ))
        .unwrap();
    let res = app.oneshot(notif).await.unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert!(
        res.headers().get("content-type").is_none(),
        "202 Accepted must not include content-type header"
    );
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.is_empty(), "202 Accepted must have an empty body");
}

#[tokio::test]
async fn mcp_trace_captures_headers_bodies_and_evicts_past_20() {
    let (state, token) = bearer_state(&["tools:read"]);
    let ws_id = auth::default_workspace().to_string();
    let app = mcp_app_for_workspace(ws_id.clone(), state.clone());

    // 1. Initialize request (seq 0)
    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("x-custom-client", "inspector-init")
        .body(initialize_body())
        .unwrap();
    let init_res = app.clone().oneshot(init_req).await.unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    // 2. Send 24 ping requests (total = 25 requests -> oldest 5 must be evicted, keeping 20 newest)
    for seq in 1..=24u32 {
        let ping_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .header("x-test-seq", seq.to_string())
            .body(Body::from(
                serde_json::json!({"jsonrpc":"2.0","id":seq + 1,"method":"ping"}).to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(ping_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    let traces = state.control.request_traces.recent(&ws_id);
    assert_eq!(
        traces.len(),
        crate::logging::MAX_WORKSPACE_REQUEST_TRACES,
        "trace store must retain at most 20 newest requests"
    );

    // Newest entry is seq 24; oldest retained entry is seq 5 (init + seq 1..=4 evicted)
    let newest = &traces[0];
    let oldest = &traces[traces.len() - 1];
    assert_eq!(newest.method, "POST");
    assert_eq!(newest.path, "/mcp");
    assert_eq!(newest.rpc_method.as_deref(), Some("ping"));
    assert_eq!(newest.status, 200);
    assert!(
        newest
            .request_headers
            .iter()
            .any(|(k, v)| k == "x-test-seq" && v == "24"),
        "newest trace must preserve received custom request headers"
    );
    assert!(
        newest
            .request_headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer [REDACTED]"),
        "authorization header value must be redacted while keeping scheme"
    );
    assert!(
        !newest
            .request_headers
            .iter()
            .any(|(_, v)| v.contains(&token)),
        "raw bearer token must never appear in captured headers"
    );
    assert!(
        newest
            .response_headers
            .iter()
            .any(|(k, v)| k == "content-type" && v.contains("application/json")),
        "response headers must be captured"
    );
    assert!(newest.request_body.contains(r#""method": "ping""#));
    assert!(newest.response_body.contains(r#""result""#));

    assert!(
        oldest
            .request_headers
            .iter()
            .any(|(k, v)| k == "x-test-seq" && v == "5"),
        "oldest retained entry must be seq 5 after 25 total requests"
    );
    assert!(
        !traces.iter().any(|t| t
            .request_headers
            .iter()
            .any(|(k, _)| k == "x-custom-client")),
        "initial request must have been evicted once count exceeded 20"
    );

    state.control.request_traces.clear(&ws_id);
    assert!(state.control.request_traces.recent(&ws_id).is_empty());
}

#[tokio::test]
async fn mcp_knowledge_write_requires_both_scope_and_session_delegation() {
    let (state, token) = bearer_state(&["tools:read", "knowledges:read", "knowledges:write"]);
    state.runtime.start_queue();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-kw-proj-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    let ws_id = auth::default_workspace().to_string();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    let app = mcp_router(state.max_body).with_state(state.clone());

    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let kw_sid = "99999999-2222-4333-8444-555555555555";
    seed_test_session(&state, kw_sid);
    let kw_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "knowledge.write",
            "arguments": { "session_id": kw_sid, "path": "notes.md", "content": "# Delegated\n" }
        }
    });

    // 1. Token has knowledges:write, but session is NOT delegated -> 403 knowledge_write_not_delegated
    let r_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &sid)
                .body(Body::from(kw_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_denied.status(), StatusCode::FORBIDDEN);
    let j_denied = json_body(r_denied).await;
    assert_eq!(
        j_denied["error"]["data"]["code"],
        "knowledge_write_not_delegated"
    );

    // 2. Also blocked via batch.exec without session delegation
    let batch_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "batch.exec",
            "arguments": {
                "session_id": kw_sid,
                "steps": [
                    { "name": "knowledge.write", "arguments": { "path": "notes.md", "content": "# Batch\n" } }
                ]
            }
        }
    });
    let r_batch_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &sid)
                .body(Body::from(batch_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_batch_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r_batch_denied).await["error"]["data"]["code"],
        "knowledge_write_not_delegated"
    );

    // 3. Grant per-session delegation (and satisfy greenfield profiling gate) -> knowledge.write succeeds (200 OK)
    crate::knowledges::write_project_profile(&proj, &Default::default(), now_ms()).unwrap();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::set_user_profile_skipped(conn.conn(), true, now_ms()).unwrap();
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            kw_sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let r_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &sid)
                .body(Body::from(kw_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert!(proj.join(".knowledges/notes.md").is_file());

    // 4. Revoke delegation -> rejected again (403)
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            kw_sid,
            false,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let r_revoked = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &sid)
                .body(Body::from(kw_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r_revoked).await["error"]["data"]["code"],
        "knowledge_write_not_delegated"
    );

    let _ = std::fs::remove_dir_all(&proj);
}

#[tokio::test]
async fn mcp_ticket_lifecycle_requires_both_scope_and_session_delegation() {
    let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    state.runtime.start_queue();
    let ws_id = auth::default_workspace().to_string();
    let app = mcp_router(state.max_body).with_state(state.clone());

    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let lead_sid = "88888888-2222-4333-8444-555555555555";
    let worker_sid = "77777777-2222-4333-8444-555555555555";
    seed_test_session(&state, lead_sid);
    seed_test_session(&state, worker_sid);

    let call_tool = |id: i64, payload: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        let sid = sid.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "method": "tools/call",
                            "params": payload
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // 1. Token has tickets:write, but undelegated session is rejected 403 `ticket_create_not_delegated`
    //    across ticket.create, ticket.delete, ticket.freeze, plan.create, plan.update, plan.promote, and batch.exec.
    for (idx, payload) in [
        serde_json::json!({
            "name": "ticket.create",
            "arguments": { "session_id": lead_sid, "title": "Blocked", "knowledge_refs": [".knowledges/plan.md"] }
        }),
        serde_json::json!({
            "name": "ticket.delete",
            "arguments": { "session_id": lead_sid, "ticket_id": "t_any", "reason": "cleanup" }
        }),
        serde_json::json!({
            "name": "ticket.freeze",
            "arguments": { "session_id": lead_sid, "ticket_id": "t_any", "reason": "hold" }
        }),
        serde_json::json!({
            "name": "plan.create",
            "arguments": { "session_id": lead_sid, "title": "Blocked Plan" }
        }),
        serde_json::json!({
            "name": "plan.update",
            "arguments": { "session_id": lead_sid, "plan_id": "pl_any", "title": "Updated" }
        }),
        serde_json::json!({
            "name": "plan.promote",
            "arguments": { "session_id": lead_sid, "plan_id": "pl_any" }
        }),
        serde_json::json!({
            "name": "batch.exec",
            "arguments": {
                "session_id": lead_sid,
                "steps": [
                    { "name": "ticket.create", "arguments": { "title": "Batch blocked", "knowledge_refs": [".knowledges/plan.md"] } }
                ]
            }
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let res = call_tool((idx + 2) as i64, payload).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(res).await["error"]["data"]["code"],
            "ticket_create_not_delegated"
        );
    }

    // 2. Grant ticket.create delegation to lead_sid -> ticket.create, ticket.freeze, and ticket.delete succeed
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            lead_sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let r_create = call_tool(
        20,
        serde_json::json!({
            "name": "ticket.create",
            "arguments": {
                "session_id": lead_sid,
                "title": "Delegated ticket",
                "scope": ["src/lib.rs"],
                "knowledge_refs": [".knowledges/plan.md"]
            }
        }),
    )
    .await;
    assert_eq!(r_create.status(), StatusCode::OK);
    let created_txt = json_body(r_create).await["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let tid = serde_json::from_str::<serde_json::Value>(&created_txt).unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. An undelegated worker session CAN still claim and update the ticket
    let r_claim = call_tool(
        21,
        serde_json::json!({
            "name": "ticket.claim",
            "arguments": { "session_id": worker_sid, "ticket_id": tid }
        }),
    )
    .await;
    assert_eq!(r_claim.status(), StatusCode::OK);

    let r_release = call_tool(
        22,
        serde_json::json!({
            "name": "ticket.release",
            "arguments": { "session_id": worker_sid, "ticket_id": tid, "reason": "handoff" }
        }),
    )
    .await;
    assert_eq!(r_release.status(), StatusCode::OK);

    // 4. Delegated lead_sid can freeze and delete the ticket
    let r_freeze = call_tool(
        23,
        serde_json::json!({
            "name": "ticket.freeze",
            "arguments": { "session_id": lead_sid, "ticket_id": tid, "reason": "review" }
        }),
    )
    .await;
    assert_eq!(r_freeze.status(), StatusCode::OK);

    let r_delete = call_tool(
        24,
        serde_json::json!({
            "name": "ticket.delete",
            "arguments": { "session_id": lead_sid, "ticket_id": tid, "reason": "done" }
        }),
    )
    .await;
    assert_eq!(r_delete.status(), StatusCode::OK);

    // 5. Revoke delegation -> ticket.create rejected again (403)
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            lead_sid,
            false,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let r_revoked = call_tool(
        25,
        serde_json::json!({
            "name": "ticket.create",
            "arguments": {
                "session_id": lead_sid,
                "title": "Blocked after revoke",
                "knowledge_refs": [".knowledges/plan.md"]
            }
        }),
    )
    .await;
    assert_eq!(r_revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r_revoked).await["error"]["data"]["code"],
        "ticket_create_not_delegated"
    );
}

#[tokio::test]
async fn mcp_prompts_resources_and_tool_schemas_guide_agents() {
    let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    state.runtime.start_queue();
    let app = mcp_router(state.max_body).with_state(state);

    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let init_json = json_body(init_res).await;
    assert!(init_json["result"]["capabilities"]["prompts"].is_object());
    assert!(init_json["result"]["capabilities"]["resources"].is_object());
    let instr = init_json["result"]["instructions"].as_str().unwrap();
    assert!(instr.contains("workflow.status"));
    assert!(instr.contains("ticket.claim"));
    assert!(instr.contains("group.workflow"));
    assert!(instr.contains("tools.schema"));

    let post_rpc = |id: i64, method: &str, params: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        let sid = sid.clone();
        let method = method.to_string();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "method": method,
                            "params": params
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // 1. Default grouped tools/list exposes only caller-permitted groups; tools.schema returns full schema on demand
    let tools_res = post_rpc(2, "tools/list", serde_json::json!({})).await;
    assert_eq!(tools_res.status(), StatusCode::OK);
    let tools_json = json_body(tools_res).await;
    let tools_arr = tools_json["result"]["tools"].as_array().unwrap();
    assert!(tools_arr.len() <= 12);
    assert!(tools_arr.iter().any(|t| t["name"] == "group.tickets"));
    assert!(tools_arr.iter().any(|t| t["name"] == "tools.schema"));

    let schema_res = post_rpc(
        21,
        "tools/call",
        serde_json::json!({
            "name": "tools.schema",
            "arguments": { "session_id": null, "tool": "ticket.create" }
        }),
    )
    .await;
    assert_eq!(schema_res.status(), StatusCode::OK);
    let schema_json = json_body(schema_res).await;
    let tc_schema: serde_json::Value = serde_json::from_str(
        schema_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        tc_schema["inputSchema"]["required"],
        serde_json::json!(["session_id", "title", "files", "knowledge_refs"])
    );
    assert!(
        tc_schema["inputSchema"]["properties"]["files"]["items"]["properties"]["op"].is_object()
    );

    // 2. prompts/list and prompts/get expose built-in workflow & coding skills
    let plist_res = post_rpc(3, "prompts/list", serde_json::json!({})).await;
    assert_eq!(plist_res.status(), StatusCode::OK);
    let plist = json_body(plist_res).await;
    let prompts = plist["result"]["prompts"].as_array().unwrap();
    assert!(prompts.iter().any(|p| p["name"] == "mcp-studio-workflow"));
    assert!(
        prompts
            .iter()
            .any(|p| p["name"] == "mcp-studio-ticket-rules")
    );
    assert!(
        prompts
            .iter()
            .any(|p| p["name"] == "mcp-studio-coding-loop")
    );

    let pget_res = post_rpc(
        4,
        "prompts/get",
        serde_json::json!({ "name": "mcp-studio-ticket-rules", "arguments": { "context": "auth feature" } }),
    )
    .await;
    assert_eq!(pget_res.status(), StatusCode::OK);
    let pget = json_body(pget_res).await;
    let msg_txt = pget["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(msg_txt.contains("knowledge_refs"));
    assert!(msg_txt.contains("Current context: auth feature"));

    // 3. resources/list and resources/read expose readable runbooks
    let rlist_res = post_rpc(5, "resources/list", serde_json::json!({})).await;
    assert_eq!(rlist_res.status(), StatusCode::OK);
    let rlist = json_body(rlist_res).await;
    assert!(
        rlist["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["uri"] == "mcp-studio://skills/coding-lifecycle")
    );

    let rread_res = post_rpc(
        6,
        "resources/read",
        serde_json::json!({ "uri": "mcp-studio://skills/coding-lifecycle" }),
    )
    .await;
    assert_eq!(rread_res.status(), StatusCode::OK);
    let rread = json_body(rread_res).await;
    let rtext = rread["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(rtext.contains("buffer.open"));
}

#[tokio::test]
async fn f22_worker_bug_request_lead_review_escalation_and_webhook_e2e() {
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;

    let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    let ws_id = auth::default_workspace().to_string();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f22-http-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub fn buggy_fn() -> i32 { 0 }\npub fn other_fn() -> i32 { 1 }\n",
    )
    .unwrap();

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute(
                "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                params![proj.to_string_lossy().as_ref(), ws_id],
            )
            .unwrap();
    }
    state.runtime.start_queue();
    state.runtime.set_allow_private_dev(true);

    // Configure webhook listening for `ticket.emergency`
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let (wh_tx, wh_rx) = tokio::sync::oneshot::channel::<String>();
    let _mock_wh = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut data = Vec::new();
            let mut buf = [0u8; 2048];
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
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = wh_tx.send(String::from_utf8_lossy(&data).into_owned());
        }
    });
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let wh = mcp_studio_storage::webhooks::create(
            conn.conn(),
            Some(&ws_id),
            &format!("http://{addr}/hook"),
            &["ticket.emergency".to_string()],
            true,
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::secrets::put_secret(
            conn.conn(),
            &state.runtime.master_key.key,
            1,
            mcp_studio_storage::secrets::SecretOwnerType::Webhook,
            &wh.id,
            mcp_studio_storage::webhooks::WEBHOOK_SECRET_NAME,
            b"f22-webhook-secret",
            now_ms(),
        )
        .unwrap();
    }

    let mut sse_rx = state.control.subscribe_events();
    let app = mcp_router(state.max_body).with_state(state.clone());
    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let transport_sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let init_json = json_body(init_res).await;
    assert!(
        init_json["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("ticket.request")
    );

    let lead_sid = "11111111-aaaa-4111-8111-111111111111";
    let worker_sid = "22222222-bbbb-4222-8222-222222222222";
    let worker2_sid = "33333333-cccc-4333-8333-333333333333";
    seed_test_session(&state, lead_sid);
    seed_test_session(&state, worker_sid);
    seed_test_session(&state, worker2_sid);

    let call_tool = |id: i64, payload: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        let sid = transport_sid.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &sid)
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "method": "tools/call",
                            "params": payload
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // Initialize Lead session (delegated) and Worker sessions (undelegated)
    let _ = call_tool(
        2,
        serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": lead_sid } }),
    )
    .await;
    let _ = call_tool(
        3,
        serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": worker_sid } }),
    )
    .await;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            lead_sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap();
    }

    // 1. AST symbol validation rejects missing symbol on ticket.request
    let bad_sym = call_tool(
        4,
        serde_json::json!({
            "name": "ticket.request",
            "arguments": {
                "session_id": worker_sid,
                "title": "Bad sym",
                "reason": "test",
                "urgency": "normal",
                "knowledge_refs": [".knowledges/docs/plan.md"],
                "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "missing_sym" }]
            }
        }),
    )
    .await;
    assert_eq!(
        json_body(bad_sym).await["error"]["data"]["code"],
        "symbol_not_found"
    );

    // 2. Worker submits valid `normal` bugfix request -> succeeds without ticket_create_delegated
    let req_res = call_tool(
        5,
        serde_json::json!({
            "name": "ticket.request",
            "arguments": {
                "session_id": worker_sid,
                "title": "Fix buggy_fn return value",
                "reason": "buggy_fn returns 0 instead of 42",
                "evidence": "assert_eq!(buggy_fn(), 42) failed",
                "urgency": "normal",
                "knowledge_refs": [".knowledges/docs/plan.md"],
                "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "buggy_fn" }]
            }
        }),
    )
    .await;
    assert_eq!(req_res.status(), StatusCode::OK);
    let req_body = json_body(req_res).await;
    let req_data: serde_json::Value =
        serde_json::from_str(req_body["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let req_tid = req_data["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(req_data["state"], "requested");
    assert_eq!(req_data["created_by_session_id"], worker_sid);

    // Verify SSE `ticket.requested` emitted for Dashboard
    let mut saw_requested_sse = false;
    while let Ok((ev, _)) = sse_rx.try_recv() {
        if ev == "ticket.requested" {
            saw_requested_sse = true;
            break;
        }
    }
    assert!(saw_requested_sse, "expected ticket.requested SSE event");

    // 3. Lead Planner receives `ticket_requested` piggyback notice and workflow.status prioritizes review
    let lead_ws = call_tool(
        6,
        serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": lead_sid } }),
    )
    .await;
    let lead_ws_json = json_body(lead_ws).await;
    let notices = lead_ws_json["result"]["notices"].as_array().unwrap();
    assert!(notices.iter().any(|n| n["kind"] == "ticket_requested"));
    let lead_status: serde_json::Value = serde_json::from_str(
        lead_ws_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        lead_status["next_recommended_action"]["mode"],
        "review_request"
    );
    assert_eq!(
        lead_status["next_recommended_action"]["tool"],
        "ticket.approve_request"
    );

    // Lead reads request details (`request_reason`, `request_evidence`)
    let read_res = call_tool(
        7,
        serde_json::json!({
            "name": "ticket.read",
            "arguments": { "session_id": lead_sid, "ticket_id": req_tid }
        }),
    )
    .await;
    let read_data: serde_json::Value = serde_json::from_str(
        json_body(read_res).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(read_data["request_urgency"], "normal");
    assert_eq!(
        read_data["request_reason"],
        "buggy_fn returns 0 instead of 42"
    );
    assert_eq!(
        read_data["request_evidence"],
        "assert_eq!(buggy_fn(), 42) failed"
    );

    // Worker cannot bypass Lead review via `ticket.update`
    let bypass_res = call_tool(
        8,
        serde_json::json!({
            "name": "ticket.update",
            "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "open" }
        }),
    )
    .await;
    assert_eq!(
        json_body(bypass_res).await["error"]["data"]["code"],
        "request_review_pending"
    );

    // Lead approves keeping creator ownership (rejecting invalid revised symbol first)
    let bad_app = call_tool(
        90,
        serde_json::json!({
            "name": "ticket.approve_request",
            "arguments": {
                "session_id": lead_sid,
                "ticket_id": req_tid,
                "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "no_such_fn" }]
            }
        }),
    )
    .await;
    assert_eq!(
        json_body(bad_app).await["error"]["data"]["code"],
        "symbol_not_found"
    );

    let app_res = call_tool(
        9,
        serde_json::json!({
            "name": "ticket.approve_request",
            "arguments": { "session_id": lead_sid, "ticket_id": req_tid, "open_to_others": false }
        }),
    )
    .await;
    assert_eq!(app_res.status(), StatusCode::OK);

    // Other worker cannot sabotage or claim creator-locked open ticket via ticket.update
    let sab_cancel = call_tool(
        91,
        serde_json::json!({
            "name": "ticket.update",
            "arguments": { "session_id": worker2_sid, "ticket_id": req_tid, "state": "cancelled" }
        }),
    )
    .await;
    assert_eq!(
        json_body(sab_cancel).await["error"]["data"]["code"],
        "creator_ownership_locked"
    );
    let claim_via_update = call_tool(
        92,
        serde_json::json!({
            "name": "ticket.update",
            "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "claimed" }
        }),
    )
    .await;
    assert_eq!(
        json_body(claim_via_update).await["error"]["data"]["code"],
        "invalid_state"
    );

    // Worker sees `my_priority` claim as action #1, claims it, cannot `ticket.release` or `ticket.update(open)`
    let worker_ws = call_tool(
        10,
        serde_json::json!({ "name": "workflow.status", "arguments": { "session_id": worker_sid } }),
    )
    .await;
    let worker_status: serde_json::Value = serde_json::from_str(
        json_body(worker_ws).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        worker_status["next_recommended_action"]["tool"],
        "ticket.claim"
    );
    assert_eq!(
        worker_status["tickets"]["my_priority"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let claim_res = call_tool(
        11,
        serde_json::json!({ "name": "ticket.claim", "arguments": { "session_id": worker_sid, "ticket_id": req_tid } }),
    )
    .await;
    assert_eq!(claim_res.status(), StatusCode::OK);

    let rel_res = call_tool(
        12,
        serde_json::json!({ "name": "ticket.release", "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "reason": "nope" } }),
    )
    .await;
    assert_eq!(
        json_body(rel_res).await["error"]["data"]["code"],
        "creator_ownership_locked"
    );

    let upd_open = call_tool(
        13,
        serde_json::json!({ "name": "ticket.update", "arguments": { "session_id": worker_sid, "ticket_id": req_tid, "state": "open" } }),
    )
    .await;
    assert_eq!(
        json_body(upd_open).await["error"]["data"]["code"],
        "creator_ownership_locked"
    );

    // 4. Worker submits `emergency` request on `other_fn` -> 1-minute janitor escalation + HMAC webhook
    let emg_res = call_tool(
        14,
        serde_json::json!({
            "name": "ticket.request",
            "arguments": {
                "session_id": worker_sid,
                "title": "Fix other_fn emergency",
                "reason": "production crash in other_fn",
                "urgency": "emergency",
                "knowledge_refs": [".knowledges/docs/plan.md"],
                "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "other_fn" }]
            }
        }),
    )
    .await;
    assert_eq!(emg_res.status(), StatusCode::OK);
    let emg_data: serde_json::Value = serde_json::from_str(
        json_body(emg_res).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let emg_tid = emg_data["ticket_id"].as_str().unwrap().to_string();
    let esc_at = emg_data["emergency_at"].as_i64().unwrap();

    let (_, _, escalated) = state.runtime.run_janitor_tick_with_events(esc_at).unwrap();
    assert_eq!(escalated.len(), 1);
    assert_eq!(escalated[0].1, emg_tid);

    for (ews, etid, csid) in escalated {
        crate::observability::dispatch_webhooks_for_event(
            &state,
            Some(ews.as_str()),
            "ticket.emergency",
            serde_json::json!({
                "workspace_id": ews,
                "ticket_id": etid,
                "created_by_session_id": csid,
                "reason": "lead_review_timeout_60s",
            })
            .to_string(),
        );
    }
    let wh_req = tokio::time::timeout(std::time::Duration::from_secs(3), wh_rx)
        .await
        .expect("expected ticket.emergency webhook delivery")
        .unwrap();
    let wh_lower = wh_req.to_ascii_lowercase();
    assert!(
        wh_lower.contains("x-mcp-studio-event: ticket.emergency"),
        "{wh_req}"
    );
    assert!(
        wh_lower.contains("x-mcp-studio-signature-256: sha256="),
        "{wh_req}"
    );
    assert!(wh_req.contains(&emg_tid));

    // 5. Lead releases ownership on emergency ticket so worker2_sid can claim it
    let rel_own = call_tool(
        15,
        serde_json::json!({
            "name": "ticket.release_ownership",
            "arguments": { "session_id": lead_sid, "ticket_id": emg_tid, "reason": "reassign" }
        }),
    )
    .await;
    assert_eq!(rel_own.status(), StatusCode::OK);

    let w2_claim = call_tool(
        16,
        serde_json::json!({ "name": "ticket.claim", "arguments": { "session_id": worker2_sid, "ticket_id": emg_tid } }),
    )
    .await;
    assert_eq!(w2_claim.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&proj);
}

#[tokio::test]
async fn f23_profile_onboarding_initialize_digest_and_active_resource_e2e() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_f23_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let (state, token) = bearer_state(&["tools:read", "tickets:read", "knowledges:write"]);
    let ws_id = auth::default_workspace().to_string();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute(
                "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                params![dir.to_string_lossy().as_ref(), ws_id],
            )
            .unwrap();
    }
    state.runtime.start_queue();
    let app = mcp_router(state.max_body).with_state(state.clone());

    let post_rpc = |app: Router, body: serde_json::Value, sid: Option<&str>| {
        let auth_hdr = format!("Bearer {token}");
        let sid_owned = sid.map(str::to_string);
        async move {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", auth_hdr);
            if let Some(s) = sid_owned {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            app.oneshot(b.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap()
        }
    };

    // 1. Initialize handshake & verify 7-step onboarding prompt exists
    let init_res = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
        }),
        None,
    )
    .await;
    assert_eq!(init_res.status(), StatusCode::OK);
    let http_sid = init_res
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let prompt_res = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "prompts/get",
            "params": { "name": "mcp-studio-profile-onboarding" }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(prompt_res.status(), StatusCode::OK);
    let prompt_j = json_body(prompt_res).await;
    let prompt_txt = prompt_j["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(prompt_txt.contains("Vision & Core Flow"));
    assert!(prompt_txt.contains("https://github.com/rachmanzz/skills"));
    assert!(prompt_txt.contains("Definition of Done"));

    // 2. First workflow.status -> profile_onboarding
    let wf1_res = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "workflow.status", "arguments": { "session_id": null } }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(wf1_res.status(), StatusCode::OK);
    let wf1_j = json_body(wf1_res).await;
    let wf1: serde_json::Value =
        serde_json::from_str(wf1_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let body_sid = wf1["session_id"].as_str().unwrap().to_string();
    assert_eq!(wf1["current_stage"], "profile_onboarding");
    assert_eq!(wf1["active_profile"]["user_profile_ready"], false);
    assert_eq!(wf1["active_profile"]["project_profile_ready"], false);

    // 3. Save Global User Profile in SQLite (never touches repo .knowledges/)
    let set_u = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "profile.set_user",
                "arguments": {
                    "session_id": body_sid,
                    "role": "solo_dev",
                    "engineering_maturity": "senior_systems",
                    "autonomy_level": "execute_first",
                    "negative_constraints": ["No premature abstractions"]
                }
            }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(set_u.status(), StatusCode::OK);
    assert!(!dir.join(".knowledges").exists());

    // Delegate knowledge.write so profile.set_project can write Tier 0 .knowledges/project-profile.md
    let now_test = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            &body_sid,
            true,
            "user",
            Some("op"),
            now_test,
        )
        .unwrap();
    }

    // 4. Save Project Profile (prototype -> production triggers recalibration hint)
    let set_p1 = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "profile.set_project",
                "arguments": {
                    "session_id": body_sid,
                    "project_type": "backend_service",
                    "phase": "prototype",
                    "stack_familiarity": "intermediate",
                    "principles": ["KISS", "YAGNI", "SRP"],
                    "audit_cadence": "every_change",
                    "audit_skills": ["architecture-and-config-hygiene"],
                    "dod_preset": "prototype",
                    "vision": "Fast Rust MCP server",
                    "user_confirmed": true,
                    "confidence_score": 90
                }
            }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(set_p1.status(), StatusCode::OK);
    assert!(dir.join(".knowledges/project-profile.md").is_file());
    assert!(dir.join(".knowledges/map.json").is_file());
    assert!(dir.join(".knowledges/README.md").is_file());
    assert!(dir.join("skills-lock.json").is_file());

    let set_p2 = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "profile.set_project",
                "arguments": {
                    "session_id": body_sid,
                    "phase": "production",
                    "user_confirmed": true,
                    "confidence_score": 95
                }
            }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(set_p2.status(), StatusCode::OK);
    let p2_j = json_body(set_p2).await;
    let p2_data: serde_json::Value =
        serde_json::from_str(p2_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        p2_data["phase_recalibration_hint"]
            .as_str()
            .unwrap()
            .contains("production")
    );

    // 5. Simulate 1 audit-tracked change -> audit_due becomes true
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::record_workspace_audit_change(conn.conn(), &ws_id, now_test)
            .unwrap();
    }

    // 6. Fresh initialize handshake injects compact constitution digest into instructions
    let init2 = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test2", "version": "1.0" } }
        }),
        None,
    )
    .await;
    assert_eq!(init2.status(), StatusCode::OK);
    let init2_j = json_body(init2).await;
    let instr = init2_j["result"]["instructions"].as_str().unwrap();
    assert!(instr.contains("Active Profile & Constitution (D41)"));
    assert!(instr.contains("role=solo_dev"));
    assert!(instr.contains("principles=[KISS>YAGNI>SRP]"));
    assert!(instr.contains("status=DUE NOW"));

    // 7. resources/read mcp-studio://profile/active returns live profile + audit_due=true
    let res_read = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": { "uri": "mcp-studio://profile/active" }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(res_read.status(), StatusCode::OK);
    let res_j = json_body(res_read).await;
    let res_payload: serde_json::Value =
        serde_json::from_str(res_j["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(res_payload["audit_due"], true);
    assert_eq!(res_payload["user_profile"]["role"], "solo_dev");
    assert_eq!(res_payload["project_profile"]["phase"], "production");

    // 8. profile.mark_audit_done resets audit_due to false
    let mark_done = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "profile.mark_audit_done",
                "arguments": { "session_id": body_sid }
            }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(mark_done.status(), StatusCode::OK);
    let md_j = json_body(mark_done).await;
    let md_data: serde_json::Value =
        serde_json::from_str(md_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(md_data["audit_due"], false);
    assert_eq!(md_data["changes_since_audit"], 0);

    // 9. profile.defer_audit suppresses audit_due across changes until threshold
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::record_workspace_audit_change(conn.conn(), &ws_id, now_test)
            .unwrap();
    }
    let defer_resp = post_rpc(
        app.clone(),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "profile.defer_audit",
                "arguments": {
                    "session_id": body_sid,
                    "defer_for_changes": 2,
                    "reason": "fix wave"
                }
            }
        }),
        Some(&http_sid),
    )
    .await;
    assert_eq!(defer_resp.status(), StatusCode::OK);
    let defer_j = json_body(defer_resp).await;
    let defer_data: serde_json::Value =
        serde_json::from_str(defer_j["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(defer_data["audit_due"], false);
    assert_eq!(defer_data["audit_deferred"], true);
    assert_eq!(defer_data["audit_deferred_until_changes"], 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn aud22_session_id_precedence_no_orphan_and_untruncated_output() {
    let (state, tok) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    state.runtime.set_output_budgets(8_192, 512);
    state.runtime.start_queue();
    let app = mcp_router(state.max_body).with_state(state.clone());

    async fn post_mcp(
        app: &Router,
        tok: &str,
        hdr_sid: Option<&str>,
        payload: serde_json::Value,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"));
        if let Some(s) = hdr_sid {
            b = b.header(mcp::SESSION_HEADER, s);
        }
        let res = app
            .clone()
            .oneshot(b.body(Body::from(payload.to_string())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            sid,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    let (s_init, h1_opt, _) = post_mcp(
        &app,
        &tok,
        None,
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    )
    .await;
    assert_eq!(s_init, StatusCode::OK);
    let h1 = h1_opt.unwrap();

    // 1. Hallucinated/unknown UUID is rejected 400 (-32602) and does NOT create an orphan row
    let fake_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let (s_fake, _, j_fake) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{"session_id":fake_uuid}}
        }),
    )
    .await;
    assert_eq!(s_fake, StatusCode::BAD_REQUEST);
    assert_eq!(j_fake["error"]["code"], -32602);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::mcp_sessions::get_session(
                conn.conn(),
                auth::default_workspace(),
                fake_uuid,
            )
            .unwrap()
            .is_none()
        );
    }

    // 2. Denied call (missing delegation) with session_id: null does NOT create an orphan session
    let (s_deny, _, j_deny) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"ticket.create","arguments":{"session_id":null,"title":"Denied","knowledge_refs":[".knowledges/plan.md"]}}
        }),
    )
    .await;
    assert_eq!(s_deny, StatusCode::FORBIDDEN);
    assert_eq!(
        j_deny["error"]["data"]["code"],
        "ticket_create_not_delegated"
    );
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert_eq!(
            mcp_studio_storage::mcp_sessions::list_active_sessions(
                conn.conn(),
                auth::default_workspace(),
                now_ms(),
            )
            .unwrap()
            .len(),
            0
        );
    }

    // 3. Repeated/parallel turn-1 calls with session_id: null and same Mcp-Session-Id header
    //    reuse the exact same persistent UUID (no session proliferation).
    let (s_c1, _, j_c1) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{"session_id":null}}
        }),
    )
    .await;
    assert_eq!(s_c1, StatusCode::OK);
    let claimed = j_c1["result"]["session_id"].as_str().unwrap().to_string();

    let (s_c2, _, j_c2) = post_mcp(
        &app,
        &tok,
        Some(&h1),
        serde_json::json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"ticket.list","arguments":{"session_id":null}}
        }),
    )
    .await;
    assert_eq!(s_c2, StatusCode::OK);
    assert_eq!(j_c2["result"]["session_id"], claimed);

    // 4. Body session_id strictly ignores Mcp-Session-Id header (even invalid/different header)
    let (s_body, _, j_body) = post_mcp(
        &app,
        &tok,
        Some("invalid-header-that-must-be-ignored"),
        serde_json::json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"workflow.status","arguments":{"session_id":claimed}}
        }),
    )
    .await;
    assert_eq!(s_body, StatusCode::OK);
    assert_eq!(j_body["result"]["session_id"], claimed);

    // 5. Truncated large response still preserves un-truncated session_id at top & extra block
    assert_eq!(j_body["result"]["truncated"], true);
    let text0 = j_body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text0.chars().count() <= 512);
    assert!(text0.starts_with(&format!("[session_id={claimed}]\n")));
    let text1 = j_body["result"]["content"][1]["text"].as_str().unwrap();
    assert!(text1.contains(&claimed));
}

#[tokio::test]
async fn f26_workspace_oauth_routes_enforce_cors_and_options_preflight() {
    let (state, _) = bearer_state(&["tools:read"]);
    let ws = auth::default_workspace().to_string();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cors_json = serde_json::json!({
            "mode": "custom",
            "allowed_origins": ["https://inspector.example"]
        })
        .to_string();
        conn.conn()
            .execute(
                "UPDATE workspaces SET auth_mode = 'oauth' WHERE id = ?1",
                params![&ws],
            )
            .unwrap();
        mcp_studio_storage::workspaces::set_cors(conn.conn(), &ws, &cors_json, now_ms()).unwrap();
        mcp_studio_storage::auth::set_workspace_auth_methods(
            conn.conn(),
            &ws,
            &[mcp_studio_storage::auth::AuthMethodConfig {
                method: "oauth".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now_ms(),
            }],
            now_ms(),
        )
        .unwrap();
    }
    let app = mcp_router_for_workspace(ws, state.max_body).with_state(state);

    // 1. OPTIONS preflight for discovery, DCR, and token with allowed vs foreign origin
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/oauth/register",
        "/oauth/token",
    ] {
        let ok_opt = Request::builder()
            .method(Method::OPTIONS)
            .uri(path)
            .header("host", HOST)
            .header("origin", "https://inspector.example")
            .body(Body::empty())
            .unwrap();
        let res_ok = app.clone().oneshot(ok_opt).await.unwrap();
        assert_eq!(res_ok.status(), StatusCode::NO_CONTENT, "path={path}");
        assert_eq!(
            res_ok
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://inspector.example")
        );
        assert!(
            res_ok
                .headers()
                .contains_key("access-control-allow-methods")
        );

        let bad_opt = Request::builder()
            .method(Method::OPTIONS)
            .uri(path)
            .header("host", HOST)
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let res_bad = app.clone().oneshot(bad_opt).await.unwrap();
        assert_eq!(res_bad.status(), StatusCode::FORBIDDEN, "path={path}");
        assert!(
            !res_bad
                .headers()
                .contains_key("access-control-allow-origin")
        );
    }

    // 2. GET metadata & POST /oauth/register attach ACAO for allowed origin, deny foreign, allow no-origin
    let meta_ok = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-authorization-server")
        .header("host", HOST)
        .header("origin", "https://inspector.example")
        .body(Body::empty())
        .unwrap();
    let res_meta_ok = app.clone().oneshot(meta_ok).await.unwrap();
    assert_eq!(res_meta_ok.status(), StatusCode::OK);
    assert_eq!(
        res_meta_ok
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://inspector.example")
    );

    let reg_payload = serde_json::json!({
        "client_name": "Inspector",
        "redirect_uris": ["https://inspector.example/callback"]
    })
    .to_string();
    let reg_foreign = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header("host", HOST)
        .header("origin", "https://evil.example")
        .header("content-type", "application/json")
        .body(Body::from(reg_payload.clone()))
        .unwrap();
    let res_reg_bad = app.clone().oneshot(reg_foreign).await.unwrap();
    assert_eq!(res_reg_bad.status(), StatusCode::FORBIDDEN);

    let reg_no_orig = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(reg_payload))
        .unwrap();
    let res_reg_ok = app.oneshot(reg_no_orig).await.unwrap();
    assert_eq!(res_reg_ok.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn mcp_lsp_exec_requires_session_delegation_across_direct_batch_revoke_and_fallback() {
    let (state, token) = bearer_state(&["tools:read", "tickets:read"]);
    state.runtime.start_queue();
    let ws_id = auth::default_workspace().to_string();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f27-lsp-http-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("scripts")).unwrap();
    std::fs::write(
        proj.join("scripts/player.gd"),
        "class_name Player\nfunc move_unit(delta: float) -> void:\n\tpass\n",
    )
    .unwrap();

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                symbol_source: Some("lsp".into()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }

    let app = mcp_router(state.max_body).with_state(state.clone());
    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let hdr_sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();

    let agent_sid = "99999999-2222-4333-8444-555555555555";
    seed_test_session(&state, agent_sid);

    let call_tool = |id: i64, payload: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        let hdr_sid = hdr_sid.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .header(mcp::SESSION_HEADER, &hdr_sid)
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "method": "tools/call",
                            "params": payload
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // 1. workflow.status reports `lsp_exec_delegated == false` and `can_exec_lsp == false`
    let wf_before = call_tool(
        10,
        serde_json::json!({
            "name": "workflow.status",
            "arguments": { "session_id": agent_sid }
        }),
    )
    .await;
    assert_eq!(wf_before.status(), StatusCode::OK);
    let wf_before_json: serde_json::Value = serde_json::from_str(
        json_body(wf_before).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(wf_before_json["session_role"]["lsp_exec_delegated"], false);
    assert_eq!(wf_before_json["session_role"]["can_exec_lsp"], false);

    // 2. Undelegated session rejected 403 `lsp_not_delegated` for direct call and `batch.exec`
    for (idx, payload) in [
        serde_json::json!({
            "name": "symbol.list",
            "arguments": { "session_id": agent_sid, "path": "scripts/player.gd" }
        }),
        serde_json::json!({
            "name": "batch.exec",
            "arguments": {
                "session_id": agent_sid,
                "steps": [
                    { "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }
                ]
            }
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let res = call_tool((20 + idx) as i64, payload).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(res).await["error"]["data"]["code"],
            "lsp_not_delegated"
        );
    }

    // 3. Grant `lsp_exec` delegation -> workflow.status flips true and calls pass HTTP delegation gate
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
            conn.conn(),
            &ws_id,
            agent_sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }

    let wf_granted = call_tool(
        30,
        serde_json::json!({
            "name": "workflow.status",
            "arguments": { "session_id": agent_sid }
        }),
    )
    .await;
    assert_eq!(wf_granted.status(), StatusCode::OK);
    let wf_granted_json: serde_json::Value = serde_json::from_str(
        json_body(wf_granted).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(wf_granted_json["session_role"]["lsp_exec_delegated"], true);
    assert_eq!(wf_granted_json["session_role"]["can_exec_lsp"], true);

    // Delegated session passes the delegation gate; since no GDScript LSP binary is installed,
    // runtime returns JSON-RPC tool error `ast_error` (not 403 `lsp_not_delegated`).
    let res_direct_del = call_tool(
        31,
        serde_json::json!({
            "name": "symbol.list",
            "arguments": { "session_id": agent_sid, "path": "scripts/player.gd" }
        }),
    )
    .await;
    assert_ne!(res_direct_del.status(), StatusCode::FORBIDDEN);
    let body_direct_del = json_body(res_direct_del).await;
    assert_ne!(
        body_direct_del["error"]["data"]["code"],
        "lsp_not_delegated"
    );

    let res_batch_del = call_tool(
        32,
        serde_json::json!({
            "name": "batch.exec",
            "arguments": {
                "session_id": agent_sid,
                "steps": [
                    { "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }
                ]
            }
        }),
    )
    .await;
    assert_ne!(res_batch_del.status(), StatusCode::FORBIDDEN);
    let body_batch_del = json_body(res_batch_del).await;
    assert_ne!(body_batch_del["error"]["data"]["code"], "lsp_not_delegated");

    // 4. Revoke `lsp_exec` delegation on active session -> immediately blocked again (403)
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
            conn.conn(),
            &ws_id,
            agent_sid,
            false,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }
    let res_revoked = call_tool(
        40,
        serde_json::json!({
            "name": "symbol.list",
            "arguments": { "session_id": agent_sid, "path": "scripts/player.gd" }
        }),
    )
    .await;
    assert_eq!(res_revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(res_revoked).await["error"]["data"]["code"],
        "lsp_not_delegated"
    );

    let res_batch_revoked = call_tool(
        41,
        serde_json::json!({
            "name": "batch.exec",
            "arguments": {
                "session_id": agent_sid,
                "steps": [
                    { "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }
                ]
            }
        }),
    )
    .await;
    assert_eq!(res_batch_revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(res_batch_revoked).await["error"]["data"]["code"],
        "lsp_not_delegated"
    );

    // 5. Switching workspace to `symbol_source = "auto"` allows clean tree-sitter fallback
    //    for undelegated sessions without spawning LSP
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("auto".into()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    state.runtime.invalidate_workspace_meta(&ws_id);
    let res_auto = call_tool(
        50,
        serde_json::json!({
            "name": "symbol.list",
            "arguments": { "session_id": agent_sid, "path": "scripts/player.gd" }
        }),
    )
    .await;
    assert_eq!(res_auto.status(), StatusCode::OK);
    let auto_payload: serde_json::Value = serde_json::from_str(
        json_body(res_auto).await["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(auto_payload["symbols"][0]["name"], "Player");
    assert_eq!(auto_payload["symbols"][1]["name"], "move_unit");
    assert_ne!(auto_payload["backend"], "lsp+treesitter");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f28_http_oauth_single_session_24h_ttl_5h_refresh_and_rollover() {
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

    let (state, _bearer) = bearer_state(&["tools:read", "tickets:read"]);
    state.runtime.start_queue();
    let ws_id = auth::default_workspace().to_string();
    let base = resource_base(&state, &ws_id).unwrap();
    let expected_res = format!("{base}/mcp");
    let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");
    let now = now_ms();

    let (user_id, client_id) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute(
                "UPDATE workspaces SET auth_mode = 'oauth' WHERE id = ?1",
                params![&ws_id],
            )
            .unwrap();
        mcp_studio_storage::auth::set_workspace_auth_methods(
            conn.conn(),
            &ws_id,
            &[mcp_studio_storage::auth::AuthMethodConfig {
                method: "oauth".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now,
            }],
            now,
        )
        .unwrap();
        let uid = mcp_studio_storage::accounts::create_user(
            conn.conn(),
            "f28_http_user",
            "F28 HTTP User",
            "hash",
            now,
        )
        .unwrap()
        .id;
        let cli = mcp_studio_storage::auth::create_dynamic_client(
            conn.conn(),
            &mcp_studio_storage::auth::NewDynamicOAuthClient {
                workspace_id: &ws_id,
                client_name: "F28 HTTP Client",
                redirect_uris: std::slice::from_ref(&cb_uri),
                grant_types: &[
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                response_types: &["code".to_string()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &["tools:read".to_string(), "tickets:read".to_string()],
                now,
            },
        )
        .unwrap();
        (uid, cli.client_id)
    };

    let app = mcp_router(state.max_body).with_state(state.clone());

    let mint_oauth_token = |single_session: bool, verifier: &str| {
        let state = state.clone();
        let ws_id = ws_id.clone();
        let client_id = client_id.clone();
        let cb_uri = cb_uri.clone();
        let expected_res = expected_res.clone();
        let app = app.clone();
        let verifier = verifier.to_string();
        async move {
            let code = mcp_studio_storage::accounts::new_token();
            let challenge = b64url_nopad(&Sha256::digest(verifier.as_bytes()));
            let ts = now_ms();
            {
                let conn = mcp_studio_core::lock(&state.runtime.db);
                mcp_studio_storage::auth::store_auth_code(
                    conn.conn(),
                    &mcp_studio_storage::auth::NewAuthCode {
                        raw_code: &code,
                        workspace_id: &ws_id,
                        client_id: &client_id,
                        user_id,
                        redirect_uri: &cb_uri,
                        code_challenge: &challenge,
                        code_challenge_method: "S256",
                        scopes: &["tools:read".to_string(), "tickets:read".to_string()],
                        resource: Some(&expected_res),
                        single_session,
                        expires_at: ts + 600_000,
                        now: ts,
                        pepper: &state.runtime.token_pepper,
                    },
                )
                .unwrap();
            }
            let req = Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header("host", HOST)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={client_id}"
                )))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let j = json_body(resp).await;
            j["access_token"].as_str().unwrap().to_string()
        }
    };

    // 1. Mint a single_session=true OAuth access token via /oauth/token.
    let ss_token = mint_oauth_token(
        true,
        "f28-http-verifier-single-0123456789abcdefghijklmnopqrstuvwxyz",
    )
    .await;

    // 2. Call workflow.status with session_id: null -> mints 24h single session.
    let call_status = |tok: &str, req_id: u64, sid_arg: serde_json::Value| {
        let app = app.clone();
        let tok = tok.to_string();
        async move {
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "workflow.status",
                    "arguments": { "session_id": sid_arg }
                }
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(payload.to_string()))
                .unwrap();
            app.oneshot(req).await.unwrap()
        }
    };

    let r1 = call_status(&ss_token, 1, serde_json::Value::Null).await;
    assert_eq!(r1.status(), StatusCode::OK);
    let j1 = json_body(r1).await;
    let sid1 = j1["result"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("missing result.session_id in j1: {j1}"))
        .to_string();

    let grant_subject = format!("user:{user_id}:{client_id}");
    let (init_refreshed_at, init_expires_at) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sess = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, &sid1)
            .unwrap()
            .expect("single session persisted in mcp_sessions");
        assert_eq!(
            sess.idle_ttl_ms,
            mcp_studio_storage::mcp_sessions::SINGLE_SESSION_TTL_MS
        );
        assert_eq!(
            sess.expires_at,
            sess.created_at + mcp_studio_storage::mcp_sessions::SINGLE_SESSION_TTL_MS
        );
        let grant = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            conn.conn(),
            "workspace",
            &ws_id,
            &grant_subject,
        )
        .unwrap()
        .expect("single session grant persisted");
        assert_eq!(grant.session_key, sid1);
        assert_eq!(grant.expires_at, sess.expires_at);
        (grant.last_refreshed_at, grant.expires_at)
    };

    // 3. Reconnect call within <5h (even passing session_id: null) reuses exact same sid1
    //    WITHOUT extending expires_at yet.
    let r2 = call_status(&ss_token, 2, serde_json::Value::Null).await;
    assert_eq!(r2.status(), StatusCode::OK);
    let j2 = json_body(r2).await;
    assert_eq!(j2["result"]["session_id"].as_str(), Some(sid1.as_str()));
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let grant = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            conn.conn(),
            "workspace",
            &ws_id,
            &grant_subject,
        )
        .unwrap()
        .unwrap();
        assert_eq!(grant.last_refreshed_at, init_refreshed_at);
        assert_eq!(grant.expires_at, init_expires_at);
    }

    // 4. Simulate 5h elapsed:
    //    - Janitor WITHOUT active process does NOT extend expires_at.
    //    - Janitor WITH active process (claimed ticket) DOES refresh expires_at to tick_now + 24h.
    let five_h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_REFRESH_INTERVAL_MS;
    let ttl_24h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_TTL_MS;
    let tick_now = now_ms();
    let old_refresh = tick_now - five_h - 1_000;
    let old_exp = old_refresh + ttl_24h;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let id_hash = mcp_studio_storage::mcp_sessions::hash_session_id(&ws_id, &sid1);
        conn.conn()
            .execute(
                "UPDATE mcp_sessions SET last_seen = ?1, expires_at = ?2 WHERE id_hash = ?3",
                params![old_refresh, old_exp, id_hash],
            )
            .unwrap();
        conn.conn()
            .execute(
                "UPDATE oauth_single_session_grants
                    SET last_refreshed_at = ?1, last_seen = ?1, expires_at = ?2
                  WHERE target_kind = 'workspace' AND target_id = ?3 AND grant_subject = ?4",
                params![old_refresh, old_exp, &ws_id, &grant_subject],
            )
            .unwrap();
    }
    state.runtime.run_janitor_tick(tick_now).unwrap();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sess = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, &sid1)
            .unwrap()
            .unwrap();
        assert_eq!(
            sess.expires_at, old_exp,
            "idle session must not auto-refresh"
        );
    }

    // Attach an active claimed ticket to sid1 and run janitor again -> refreshes by 24h!
    let active_ticket_id = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t = mcp_studio_storage::tickets::create_ticket(
            conn.conn(),
            &ws_id,
            "Active single-session work",
            "keeps single session alive at 5h cadence",
            "{}",
            None,
            tick_now,
        )
        .unwrap();
        conn.conn()
            .execute(
                "UPDATE tickets
                    SET state = 'claimed', owner_agent = ?1, mcp_session_id = ?2, claim_expires_at = ?3
                  WHERE workspace_id = ?4 AND id = ?5",
                params![format!("session:{sid1}"), &sid1, tick_now + 600_000, &ws_id, &t.id],
            )
            .unwrap();
        t.id
    };
    state.runtime.run_janitor_tick(tick_now).unwrap();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sess = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, &sid1)
            .unwrap()
            .unwrap();
        assert_eq!(sess.last_seen, tick_now);
        assert_eq!(sess.expires_at, tick_now + ttl_24h);
        let grant = mcp_studio_storage::mcp_sessions::get_single_session_grant(
            conn.conn(),
            "workspace",
            &ws_id,
            &grant_subject,
        )
        .unwrap()
        .unwrap();
        assert_eq!(grant.last_refreshed_at, tick_now);
        assert_eq!(grant.expires_at, tick_now + ttl_24h);
    }

    // 5. Simulate >24h without access -> old session expires, its abandoned ticket reopens,
    //    and next HTTP request receives a brand-new 24h session (sid2 != sid1).
    let past_exp = now_ms() - 60_000;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let id_hash = mcp_studio_storage::mcp_sessions::hash_session_id(&ws_id, &sid1);
        conn.conn()
            .execute(
                "UPDATE mcp_sessions SET expires_at = ?1 WHERE id_hash = ?2",
                params![past_exp, id_hash],
            )
            .unwrap();
        conn.conn()
            .execute(
                "UPDATE oauth_single_session_grants
                    SET expires_at = ?1
                  WHERE target_kind = 'workspace' AND target_id = ?2 AND grant_subject = ?3",
                params![past_exp, &ws_id, &grant_subject],
            )
            .unwrap();
    }

    let r3 = call_status(&ss_token, 3, serde_json::Value::Null).await;
    assert_eq!(r3.status(), StatusCode::OK);
    let j3 = json_body(r3).await;
    let sid2 = j3["result"]["session_id"].as_str().unwrap().to_string();
    assert_ne!(
        sid2, sid1,
        "must issue a brand-new session after >24h expiry"
    );
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, &sid1)
                .unwrap()
                .is_none(),
            "expired single session must be cleaned up"
        );
        let sess2 = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, &sid2)
            .unwrap()
            .expect("new single session persisted");
        assert_eq!(sess2.idle_ttl_ms, ttl_24h);
        assert_eq!(sess2.expires_at, sess2.created_at + ttl_24h);
        let t_after =
            mcp_studio_storage::tickets::get_ticket(conn.conn(), &ws_id, &active_ticket_id)
                .unwrap()
                .unwrap();
        assert_eq!(
            t_after.state, "open",
            "abandoned ticket must be reopened on rollover"
        );
        let rollover_audit: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'oauth.single_session_rollover'",
                params![&ws_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rollover_audit, 1);
    }

    // 6. Standard OAuth token (single_session = false) preserves standard 1h body-UUID TTL.
    let std_token = mint_oauth_token(
        false,
        "f28-http-verifier-standard-0123456789abcdefghijklmnopqrstuv",
    )
    .await;
    let r_std = call_status(&std_token, 4, serde_json::Value::Null).await;
    assert_eq!(r_std.status(), StatusCode::OK);
    let j_std = json_body(r_std).await;
    let sid_std = j_std["result"]["session_id"].as_str().unwrap();
    assert_ne!(sid_std, sid2);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sess_std = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), &ws_id, sid_std)
            .unwrap()
            .unwrap();
        assert_eq!(
            sess_std.idle_ttl_ms,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS
        );
    }
}

#[test]
fn trace_large_json_preview_redacts_sensitive_keys() {
    let raw = r#"{"ok":true,"access_token":"super-secret-jwt","nested":{"api_key":"k123","safe":"hello"},"recovery_codes":["r1","r2"],"secret_config":{"inner":"v","arr":[1,{"brace":"}[]"}]},"totp_code":123456,"token_active":true,"empty_token":null,"tail":"kept"}"#;
    let redacted = redact_large_json_preview(raw);
    for leaked in ["super-secret-jwt", "k123", "r1", "r2", "inner", "123456"] {
        assert!(
            !redacted.contains(leaked),
            "leaked '{leaked}' in {redacted}"
        );
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&redacted).expect("redacted JSON remains valid JSON");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["access_token"], "[REDACTED]");
    assert_eq!(parsed["nested"]["api_key"], "[REDACTED]");
    assert_eq!(parsed["nested"]["safe"], "hello");
    assert_eq!(parsed["recovery_codes"], "[REDACTED]");
    assert_eq!(parsed["secret_config"], "[REDACTED]");
    assert_eq!(parsed["totp_code"], "[REDACTED]");
    assert_eq!(parsed["token_active"], "[REDACTED]");
    assert_eq!(parsed["empty_token"], "[REDACTED]");
    assert_eq!(parsed["tail"], "kept");

    // Truncated sensitive values (string, object, array, number) at preview boundary are also redacted.
    for (truncated, secret) in [
        (r#"{"ok":true,"password":"cut-mid-sec"#, "cut-mid-sec"),
        (r#"{"ok":true,"secret_obj":{"a":"hidden-val"#, "hidden-val"),
        (r#"{"ok":true,"recovery_codes":["code-999"#, "code-999"),
        (r#"{"ok":true,"otp":9876"#, "9876"),
    ] {
        let out = redact_large_json_preview(truncated);
        assert!(!out.contains(secret), "leaked '{secret}' in {out}");
        assert!(
            out.ends_with("\"[REDACTED]\""),
            "expected redacted tail, got {out}"
        );
    }
}

#[tokio::test]
async fn t29_4_mcp_memory_pressure_returns_http_503_with_retry_after_header() {
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel};

    let (state, token) = bearer_state(&["tools:read", "tools:job", "cmd:echo"]);
    state.runtime.start_queue();
    state.runtime.set_job_command_policy(
        auth::default_workspace(),
        mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo"]),
    );

    let app = mcp_router(state.max_body).with_state(state.clone());

    // Initialize MCP transport session.
    let init_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Push governor to L3 Critical so background `job.start` is shed with `memory_pressure`.
    state.runtime.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            mem_available_bytes: 256 * 1024 * 1024,
            self_rss_bytes: 64 * 1024 * 1024,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(30.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(50.0),
            cpu_cores: 8,
        },
        1_000,
    );
    assert_eq!(state.runtime.governor.level(), PressureLevel::Critical);

    let req_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "job.start",
            "arguments": { "session_id": null, "program": "echo", "args": ["hi"] }
        }
    })
    .to_string();
    let call_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header(mcp::SESSION_HEADER, &sid)
        .body(Body::from(req_body))
        .unwrap();
    let res = app.clone().oneshot(call_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let retry_hdr = res
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .expect("503 memory_pressure response must include Retry-After header")
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(retry_hdr >= 1);

    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["data"]["code"], "memory_pressure");
    assert!(v["error"]["data"]["retry_after_ms"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn mcp_tool_groups_g1_g4a_e2e_security_parity_and_modes() {
    let all_scopes: Vec<&str> = mcp_studio_storage::auth::ALLOWED_SCOPES.to_vec();
    let (state, full_token) = bearer_state(&all_scopes);
    let limited_token = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::create_token(
            conn.conn(),
            auth::default_workspace(),
            &["tools:read".to_string(), "tickets:read".to_string()],
            None,
            1,
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext
    };
    let app = mcp_router(state.max_body).with_state(state.clone());

    let init = |tok: String| {
        let app = app.clone();
        async move {
            let res = app
                .oneshot(request(Method::POST, "/mcp", Some(&tok), None))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            res.headers()
                .get(mcp::SESSION_HEADER)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        }
    };
    let full_sid_hdr = init(full_token.clone()).await;
    let limited_sid_hdr = init(limited_token.clone()).await;

    let rpc =
        |tok: String, hdr_sid: String, id: i64, method: &'static str, params: serde_json::Value| {
            let app = app.clone();
            async move {
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": method,
                    "params": params,
                })
                .to_string();
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {tok}"))
                    .header(mcp::SESSION_HEADER, &hdr_sid)
                    .body(Body::from(body))
                    .unwrap();
                app.oneshot(req).await.unwrap()
            }
        };

    // 1. Default grouped mode with full scope returns exactly 14 built-in tools
    let list_full = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        1,
        "tools/list",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(list_full.status(), StatusCode::OK);
    let full_tools = json_body(list_full).await["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(full_tools.len(), 14);

    // 2. Limited scope (tools:read + tickets:read) sees only read actions in group.tickets and hides group.git/group.editor
    let list_lim = rpc(
        limited_token.clone(),
        limited_sid_hdr.clone(),
        2,
        "tools/list",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(list_lim.status(), StatusCode::OK);
    let lim_tools = json_body(list_lim).await["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    let lim_names: Vec<&str> = lim_tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(lim_names.contains(&"group.tickets"));
    assert!(!lim_names.contains(&"group.git"));
    assert!(!lim_names.contains(&"group.editor"));
    let lim_ticket_actions: Vec<&str> = lim_tools
        .iter()
        .find(|t| t["name"] == "group.tickets")
        .unwrap()["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(lim_ticket_actions.contains(&"ticket.list"));
    assert!(!lim_ticket_actions.contains(&"ticket.claim"));

    // 3. Flat mode exposes all canonical tools; switching back restores 14
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            auth::default_workspace(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                tool_list_mode: Some("flat".to_string()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    state
        .runtime
        .invalidate_workspace_meta(auth::default_workspace());
    let list_flat = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        3,
        "tools/list",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(list_flat.status(), StatusCode::OK);
    let flat_tools = json_body(list_flat).await["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(flat_tools.len(), crate::tools::TOOLS.len());
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            auth::default_workspace(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                tool_list_mode: Some("grouped".to_string()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    state
        .runtime
        .invalidate_workspace_meta(auth::default_workspace());

    // 4. tools.schema on-demand: returns group schema, rejects denied tool with 403 tool_denied
    let grp_schema_res = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        4,
        "tools/call",
        serde_json::json!({
            "name": "tools.schema",
            "arguments": { "session_id": null, "group": "editor" }
        }),
    )
    .await;
    assert_eq!(grp_schema_res.status(), StatusCode::OK);
    let grp_schema_env = json_body(grp_schema_res).await;
    let body_sid = grp_schema_env["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let grp_schema: serde_json::Value = serde_json::from_str(
        grp_schema_env["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(grp_schema["group"], "group.editor");
    assert_eq!(grp_schema["tools"].as_array().unwrap().len(), 10);

    let denied_schema = rpc(
        limited_token.clone(),
        limited_sid_hdr.clone(),
        5,
        "tools/call",
        serde_json::json!({
            "name": "tools.schema",
            "arguments": { "session_id": null, "tool": "git.push" }
        }),
    )
    .await;
    assert_eq!(denied_schema.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(denied_schema).await["error"]["data"]["code"],
        "tool_denied"
    );

    // 5. Executing ticket.list via group.tickets matches direct canonical call
    let via_group = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        6,
        "tools/call",
        serde_json::json!({
            "name": "group.tickets",
            "arguments": {
                "session_id": body_sid,
                "action": "ticket.list",
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(via_group.status(), StatusCode::OK);
    let direct = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        7,
        "tools/call",
        serde_json::json!({
            "name": "ticket.list",
            "arguments": { "session_id": body_sid }
        }),
    )
    .await;
    assert_eq!(direct.status(), StatusCode::OK);
    assert_eq!(
        json_body(via_group).await["result"]["content"][0]["text"],
        json_body(direct).await["result"]["content"][0]["text"]
    );

    // 6. Reject cross-group, nested group/batch, group inside batch.exec, and session_id_conflict with -32602
    for (id, params) in [
        (
            8,
            serde_json::json!({
                "name": "group.files",
                "arguments": { "session_id": body_sid, "action": "git.push", "arguments": {} }
            }),
        ),
        (
            9,
            serde_json::json!({
                "name": "group.tickets",
                "arguments": { "session_id": body_sid, "action": "group.files", "arguments": {} }
            }),
        ),
        (
            10,
            serde_json::json!({
                "name": "group.tickets",
                "arguments": { "session_id": body_sid, "action": "batch.exec", "arguments": {} }
            }),
        ),
        (
            11,
            serde_json::json!({
                "name": "batch.exec",
                "arguments": {
                    "session_id": body_sid,
                    "steps": [{ "name": "group.tickets", "arguments": { "action": "ticket.list" } }]
                }
            }),
        ),
        (
            12,
            serde_json::json!({
                "name": "group.tickets",
                "arguments": {
                    "session_id": body_sid,
                    "action": "ticket.list",
                    "arguments": { "session_id": "650e8400-e29b-41d4-a716-446655440000" }
                }
            }),
        ),
    ] {
        let res = rpc(
            full_token.clone(),
            full_sid_hdr.clone(),
            id,
            "tools/call",
            params,
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "case {id}");
        let j = json_body(res).await;
        assert_eq!(j["error"]["code"], -32602, "case {id}: {j}");
    }

    // 7. Security parity through group.*:
    // 7a. Scope enforcement (limited token calling ticket.claim via group.tickets -> 403)
    let lim_claim = rpc(
        limited_token.clone(),
        limited_sid_hdr.clone(),
        13,
        "tools/call",
        serde_json::json!({
            "name": "group.tickets",
            "arguments": {
                "session_id": null,
                "action": "ticket.claim",
                "arguments": { "ticket_id": "t_1" }
            }
        }),
    )
    .await;
    assert_eq!(lim_claim.status(), StatusCode::FORBIDDEN);

    // 7b. Session delegations: knowledge_write, ticket_create, and strict lsp_exec
    let kw_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        14,
        "tools/call",
        serde_json::json!({
            "name": "group.knowledge",
            "arguments": {
                "session_id": body_sid,
                "action": "knowledge.write",
                "arguments": { "path": ".knowledges/a.md", "content": "x" }
            }
        }),
    )
    .await;
    assert_eq!(kw_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(kw_denied).await["error"]["data"]["code"],
        "knowledge_write_not_delegated"
    );

    let tc_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        15,
        "tools/call",
        serde_json::json!({
            "name": "group.tickets",
            "arguments": {
                "session_id": body_sid,
                "action": "ticket.create",
                "arguments": { "title": "x", "files": [], "knowledge_refs": [] }
            }
        }),
    )
    .await;
    assert_eq!(tc_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(tc_denied).await["error"]["data"]["code"],
        "ticket_create_not_delegated"
    );

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            auth::default_workspace(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("lsp".to_string()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    state
        .runtime
        .invalidate_workspace_meta(auth::default_workspace());
    let lsp_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        16,
        "tools/call",
        serde_json::json!({
            "name": "group.symbols",
            "arguments": {
                "session_id": body_sid,
                "action": "symbol.find",
                "arguments": { "name": "foo" }
            }
        }),
    )
    .await;
    assert_eq!(lsp_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(lsp_denied).await["error"]["data"]["code"],
        "lsp_not_delegated"
    );

    // 7c. job.start forbidden binary ('sh') and dynamic cmd:{program} scope via group.jobs
    let sh_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        17,
        "tools/call",
        serde_json::json!({
            "name": "group.jobs",
            "arguments": {
                "session_id": body_sid,
                "action": "job.start",
                "arguments": { "program": "sh", "args": ["-c", "echo hi"] }
            }
        }),
    )
    .await;
    assert_eq!(sh_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(sh_denied).await["error"]["data"]["code"],
        "policy_denied"
    );

    let cmd_scope_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        18,
        "tools/call",
        serde_json::json!({
            "name": "group.jobs",
            "arguments": {
                "session_id": body_sid,
                "action": "job.start",
                "arguments": { "program": "echo", "args": ["hi"] }
            }
        }),
    )
    .await;
    assert_eq!(cmd_scope_denied.status(), StatusCode::FORBIDDEN);
    let cmd_scope_body = json_body(cmd_scope_denied).await;
    assert_eq!(cmd_scope_body["error"]["data"]["code"], "forbidden");
    assert!(
        cmd_scope_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cmd:echo"),
        "{cmd_scope_body}"
    );

    // 7d. Policy DSL (canonical tool + normalized path) and ToolPolicy denylist via group.files
    let dsl_json = serde_json::json!({
        "mode": "deny_overrides",
        "default_effect": "allow",
        "rules": [{
            "id": "deny-secret-read",
            "effect": "deny",
            "tools": ["file.read"],
            "paths": ["secrets/*"],
            "reason": "secret files blocked by policy"
        }]
    })
    .to_string();
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::set_policy_dsl(
            conn.conn(),
            auth::default_workspace(),
            &dsl_json,
            now_ms(),
        )
        .unwrap();
    }

    let dsl_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        19,
        "tools/call",
        serde_json::json!({
            "name": "group.files",
            "arguments": {
                "session_id": body_sid,
                "action": "file.read",
                "arguments": { "path": "secrets/key.txt" }
            }
        }),
    )
    .await;
    assert_eq!(dsl_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(dsl_denied).await["error"]["data"]["code"],
        "policy_denied"
    );

    state.runtime.set_tool_policy(
        auth::default_workspace(),
        mcp_studio_core::policy::ToolPolicy {
            allowlist: None,
            denylist: ["file.list"].iter().map(|s| s.to_string()).collect(),
        },
    );
    let tool_denied = rpc(
        full_token.clone(),
        full_sid_hdr.clone(),
        20,
        "tools/call",
        serde_json::json!({
            "name": "group.files",
            "arguments": {
                "session_id": body_sid,
                "action": "file.list",
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(tool_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(tool_denied).await["error"]["data"]["code"],
        "tool_denied"
    );
}

#[tokio::test]
async fn g34_agent_loop_circuit_breaker_and_session_quota() {
    use mcp_studio_storage::accounts;

    let (state, token) = bearer_state(&["tools:read", "tickets:read"]);
    state.runtime.start_queue();
    {
        let mut guard = mcp_studio_core::lock(&state.runtime.session_guard);
        guard.set_config(mcp_studio_core::policy::SessionGuardConfig {
            enabled: true,
            max_identical_calls: 3,
            max_consecutive_errors: 3,
            max_calls_per_minute: 5,
            window_ms: 60_000,
            cooldown_ms: 30_000,
            max_tracked_sessions: 64,
        });
    }

    // Create operator session + CSRF for Control Plane endpoints
    let (op_cookie, op_csrf) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let h = accounts::hash_password("strong-pass-2026").unwrap();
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
        (format!("{}={t}", crate::control::SESSION_COOKIE), c)
    };

    const CP_HOST: &str = "127.0.0.1:8787";
    let ws_id = auth::default_workspace();
    let mcp_app = mcp_router(state.max_body).with_state(state.clone());
    let cp_app = crate::control::router(state.clone());
    let mut sse_rx = state.control.subscribe_events();

    // 1. Initialize MCP session
    let init_res = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let hdr_sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let call_tool = |id: u64, body_sid: Option<String>, extra_args: serde_json::Value| {
        let app = mcp_app.clone();
        let tok = token.clone();
        let hsid = hdr_sid.clone();
        async move {
            let mut args = extra_args;
            if let Some(obj) = args.as_object_mut() {
                obj.insert(
                    "session_id".to_string(),
                    body_sid
                        .map(serde_json::Value::String)
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ticket.list",
                    "arguments": args
                }
            });
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {tok}"))
                    .header(mcp::SESSION_HEADER, hsid)
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // 2. First 3 identical calls succeed; 4th trips the circuit breaker (429 + Retry-After + replan_hint)
    let r1 = call_tool(1, None, serde_json::json!({})).await;
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 = json_body(r1).await;
    let body_sid = b1["result"]["session_id"].as_str().unwrap().to_string();

    let r2 = call_tool(2, Some(body_sid.clone()), serde_json::json!({})).await;
    assert_eq!(r2.status(), StatusCode::OK);
    let r3 = call_tool(3, Some(body_sid.clone()), serde_json::json!({})).await;
    assert_eq!(r3.status(), StatusCode::OK);

    let r4 = call_tool(4, Some(body_sid.clone()), serde_json::json!({})).await;
    assert_eq!(r4.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_hdr = r4
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(retry_hdr >= 1, "Retry-After header must be >= 1s");

    let b4 = json_body(r4).await;
    assert_eq!(b4["error"]["code"], -32029);
    assert_eq!(b4["error"]["data"]["code"], "agent_loop_detected");
    assert_eq!(b4["error"]["data"]["reason"], "identical_loop");
    assert_eq!(b4["error"]["data"]["tool"], "ticket.list");
    assert!(
        b4["error"]["data"]["cooldown_remaining_ms"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        b4["error"]["data"]["replan_hint"]
            .as_str()
            .unwrap_or("")
            .contains("ticket.list")
    );

    // 3. SSE stream received `session.circuit_tripped`
    let mut saw_circuit_sse = false;
    while let Ok((ev_name, payload)) = sse_rx.try_recv() {
        if ev_name == "session.circuit_tripped" {
            let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(v["workspace_id"], ws_id);
            assert_eq!(v["session_id"], body_sid);
            assert_eq!(v["reason"], "identical_loop");
            saw_circuit_sse = true;
            break;
        }
    }
    assert!(
        saw_circuit_sse,
        "expected session.circuit_tripped SSE event"
    );

    // 4. Prometheus metrics and workspace metrics report circuit_trips = 1
    let prom_res = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/metrics/prometheus")
                .header("host", CP_HOST)
                .header(axum::http::header::COOKIE, &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_res.status(), StatusCode::OK);
    let prom_text = String::from_utf8(
        prom_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom_text.contains("mcp_studio_workspace_circuit_trips_total{workspace=\"dev\"} 1"),
        "{prom_text}"
    );

    let ws_metrics_res = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/metrics"))
                .header("host", CP_HOST)
                .header(axum::http::header::COOKIE, &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_metrics_res.status(), StatusCode::OK);
    let ws_metrics_json = json_body(ws_metrics_res).await;
    assert_eq!(ws_metrics_json["data"]["failures"]["circuit_trips"], 1);

    // 5. GET /api/v1/workspaces/{id}/sessions exposes tripped circuit_breaker status
    let sess_res = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/sessions"))
                .header("host", CP_HOST)
                .header(axum::http::header::COOKIE, &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess_res.status(), StatusCode::OK);
    let sess_json = json_body(sess_res).await;
    let sess_item = sess_json["data"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["session_id"] == body_sid)
        .expect("active session must be listed");
    assert_eq!(sess_item["circuit_breaker"]["status"], "tripped");
    assert_eq!(sess_item["circuit_breaker"]["tripped"], true);
    assert_eq!(
        sess_item["circuit_breaker"]["trip_reason"],
        "identical_loop"
    );

    // 6. POST /api/v1/workspaces/{id}/sessions/{session_id}/reset-breaker requires CSRF, resets breaker, and writes audit_log
    let reset_no_csrf = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/sessions/{body_sid}/reset-breaker"
                ))
                .header("host", CP_HOST)
                .header(axum::http::header::COOKIE, &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_no_csrf.status(), StatusCode::FORBIDDEN);

    let reset_ok = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/sessions/{body_sid}/reset-breaker"
                ))
                .header("host", CP_HOST)
                .header(axum::http::header::COOKIE, &op_cookie)
                .header("x-csrf-token", &op_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_ok.status(), StatusCode::OK);
    let reset_json = json_body(reset_ok).await;
    assert_eq!(reset_json["data"]["reset"], true);
    assert_eq!(reset_json["data"]["was_tracked"], true);
    assert_eq!(reset_json["data"]["circuit_breaker"]["tripped"], false);
    assert_eq!(reset_json["data"]["circuit_breaker"]["status"], "healthy");

    let audit_count: i64 = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'session.circuit_breaker_reset' AND target_id = ?1",
                params![body_sid],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(audit_count, 1);

    // 7. After manual reset, session immediately resumes; distinct calls hit per-session quota (5/min) on 6th call
    for i in 0..5 {
        let ok_res = call_tool(
            10 + i,
            Some(body_sid.clone()),
            serde_json::json!({ "cursor_hint": format!("page-{i}") }),
        )
        .await;
        assert_eq!(ok_res.status(), StatusCode::OK, "call {i} should succeed");
    }
    let quota_res = call_tool(
        20,
        Some(body_sid.clone()),
        serde_json::json!({ "cursor_hint": "page-5" }),
    )
    .await;
    assert_eq!(quota_res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        quota_res
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER)
    );
    let quota_json = json_body(quota_res).await;
    assert_eq!(quota_json["error"]["code"], -32029);
    assert_eq!(
        quota_json["error"]["data"]["code"],
        "session_tool_quota_exceeded"
    );
    assert!(
        !quota_json["error"]["data"]["replan_hint"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
}

#[tokio::test]
async fn g35_cross_workspace_contract_watchers_and_d21_isolation() {
    use mcp_studio_storage::{accounts, workspaces};

    const CP_HOST: &str = "127.0.0.1:8787";

    let base_dir = std::env::temp_dir().join(format!(
        "mcp-studio-g35-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let provider_dir = base_dir.join("provider_proj");
    let consumer_dir = base_dir.join("consumer_proj");
    std::fs::create_dir_all(provider_dir.join("src")).unwrap();
    std::fs::create_dir_all(provider_dir.join("api")).unwrap();
    std::fs::create_dir_all(&consumer_dir).unwrap();

    std::fs::write(
        provider_dir.join("src/api.rs"),
        "pub fn create_order(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .unwrap();
    std::fs::write(
        provider_dir.join("api/openapi.yaml"),
        "openapi: 3.1.0\ninfo:\n  version: 1.0.0\n",
    )
    .unwrap();

    let db_path = base_dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &base_dir.join("b"), 1).unwrap();
    mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();

    let provider_id = auth::default_workspace().to_string();
    let runtime = crate::tools::ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![base_dir.clone()],
    );
    runtime.start_queue();

    let cfg = crate::config::Config::default();
    let state = build_state(
        &cfg,
        &base_dir.to_string_lossy(),
        runtime.clone(),
        None,
        Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
    );

    // Configure provider project_dir, create consumer workspace, bearer tokens, and operator session.
    let (consumer_id, provider_token, consumer_token, op_cookie, op_csrf) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::update(
            conn.conn(),
            &provider_id,
            &workspaces::WorkspacePatch {
                project_dir: Some(provider_dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
        conn.conn()
            .execute(
                "UPDATE workspaces SET auth_mode = 'bearer' WHERE id = ?1",
                params![provider_id],
            )
            .unwrap();
        let consumer_ws = workspaces::create(
            conn.conn(),
            &workspaces::NewWorkspace {
                slug: "consumer-app".to_string(),
                title: "Consumer App".to_string(),
                description: String::new(),
                project_dir: consumer_dir.to_string_lossy().into_owned(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.to_string(),
                preferred_port: Some(9935),
                mcp_name: "consumer-app".to_string(),
                mcp_version: "0.1.0".to_string(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".to_string(),
                auto_start: false,
                symbol_source: "auto".to_string(),
                ignored_paths_json: "[]".to_string(),
            },
            now_ms(),
        )
        .unwrap();

        let full_scopes: Vec<String> = vec![
            "tools:read".into(),
            "tickets:read".into(),
            "tickets:write".into(),
        ];
        let p_tok = mcp_studio_storage::auth::create_token(
            conn.conn(),
            &provider_id,
            &full_scopes,
            None,
            1,
            &runtime.token_pepper,
        )
        .unwrap()
        .plaintext;
        let c_tok = mcp_studio_storage::auth::create_token(
            conn.conn(),
            &consumer_ws.id,
            &full_scopes,
            None,
            1,
            &runtime.token_pepper,
        )
        .unwrap()
        .plaintext;

        let h = accounts::hash_password("strong-pass-2026").unwrap();
        accounts::create_user(conn.conn(), "admin", "Admin", &h, 10).unwrap();
        let t = accounts::new_token();
        let c = accounts::new_token();
        let th = accounts::token_hash(&t);
        let ch = accounts::token_hash(&c);
        accounts::insert_session(
            conn.conn(),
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
        (
            consumer_ws.id,
            p_tok,
            c_tok,
            format!("{}={t}", crate::control::SESSION_COOKIE),
            c,
        )
    };

    let cp_app = crate::control::router(state.clone());
    let provider_mcp =
        mcp_router_for_workspace(provider_id.clone(), state.max_body).with_state(state.clone());
    let consumer_mcp =
        mcp_router_for_workspace(consumer_id.clone(), state.max_body).with_state(state.clone());
    let mut sse_rx = state.control.subscribe_events();

    // 1. Control Plane validation: missing CSRF -> 403, self-subscription -> 422
    let no_csrf = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{consumer_id}/contract-watchers"
                ))
                .header("host", CP_HOST)
                .header("content-type", "application/json")
                .header(axum::http::header::COOKIE, &op_cookie)
                .body(Body::from(
                    serde_json::json!({
                        "provider_workspace_id": provider_id,
                        "watch_kind": "symbol",
                        "target_path": "src/api.rs",
                        "target_symbol": "create_order",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let self_sub = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{consumer_id}/contract-watchers"
                ))
                .header("host", CP_HOST)
                .header("content-type", "application/json")
                .header(axum::http::header::COOKIE, &op_cookie)
                .header("x-csrf-token", &op_csrf)
                .body(Body::from(
                    serde_json::json!({
                        "provider_workspace_id": consumer_id,
                        "watch_kind": "file",
                        "target_path": "api/openapi.yaml",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_sub.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Create AST symbol watcher (auto_request_ticket=true) and file watcher (auto_request_ticket=false)
    let sym_res = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{consumer_id}/contract-watchers"
                ))
                .header("host", CP_HOST)
                .header("content-type", "application/json")
                .header(axum::http::header::COOKIE, &op_cookie)
                .header("x-csrf-token", &op_csrf)
                .body(Body::from(
                    serde_json::json!({
                        "provider_workspace_id": provider_id,
                        "watch_kind": "symbol",
                        "target_path": "src/api.rs",
                        "target_symbol": "create_order",
                        "auto_request_ticket": true,
                        "enabled": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sym_res.status(), StatusCode::CREATED);
    let sym_json = json_body(sym_res).await;
    assert!(
        sym_json["data"]["last_known_hash"]
            .as_str()
            .unwrap()
            .starts_with("public:")
    );

    let file_res = cp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{consumer_id}/contract-watchers"
                ))
                .header("host", CP_HOST)
                .header("content-type", "application/json")
                .header(axum::http::header::COOKIE, &op_cookie)
                .header("x-csrf-token", &op_csrf)
                .body(Body::from(
                    serde_json::json!({
                        "provider_workspace_id": provider_id,
                        "watch_kind": "file",
                        "target_path": "api/openapi.yaml",
                        "auto_request_ticket": false,
                        "enabled": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(file_res.status(), StatusCode::CREATED);
    let file_json = json_body(file_res).await;
    assert!(
        file_json["data"]["last_known_hash"]
            .as_str()
            .unwrap()
            .starts_with("file:")
    );

    // 3. Seed and claim a ticket on provider covering src/api.rs and api/openapi.yaml
    let provider_tid = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn.conn(),
            &provider_id,
            "Update provider API",
            "Edit provider files",
            None,
            &serde_json::json!([
                { "op": "update", "path": "src/api.rs" },
                { "op": "update", "path": "api/openapi.yaml" }
            ])
            .to_string(),
            "[]",
            None,
            now_ms(),
        )
        .unwrap();
        t.id
    };
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "ticket.claim",
                "arguments": { "ticket_id": provider_tid }
            }),
        )
        .await
        .unwrap();

    // 4. Internal refactor on provider (body changes x+1 -> x+2, public signature unchanged) -> ZERO events!
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": provider_tid, "path": "src/api.rs" }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": provider_tid,
                    "path": "src/api.rs",
                    "replace_all": true,
                    "replacement": "pub fn create_order(x: i32) -> i32 {\n    x + 2\n}\n"
                }
            }),
        )
        .await
        .unwrap();
    let commit_refactor = state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": provider_tid,
                    "comment": "Adjust create_order internal arithmetic without changing public signature"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commit_refactor["committed"], true);
    assert_eq!(commit_refactor["contract_watcher_events"], 0);
    assert!(
        sse_rx.try_recv().is_err(),
        "internal refactor must not emit contract.upstream_changed SSE"
    );

    // 5. Breaking public signature change + OpenAPI file change on provider -> 2 events + 1 auto-ticket + SSE + audit_log
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": provider_tid, "path": "src/api.rs" }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": provider_tid,
                    "path": "src/api.rs",
                    "replace_all": true,
                    "replacement": "pub fn create_order(x: i32, currency: &str) -> i64 {\n    let _ = currency;\n    i64::from(x) + 2\n}\n"
                }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": provider_tid, "path": "api/openapi.yaml" }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": provider_tid,
                    "path": "api/openapi.yaml",
                    "replace_all": true,
                    "replacement": "openapi: 3.1.0\ninfo:\n  version: 2.0.0\n"
                }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .bypass_commit_parity_for_test
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let commit_breaking = state
        .runtime
        .call_in_workspace(
            &provider_id,
            "agent-provider",
            &serde_json::json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": provider_tid,
                    "comment": "Update create_order currency parameter and bump OpenAPI version to 2.0.0"
                }
            }),
        )
        .await
        .unwrap();
    state
        .runtime
        .bypass_commit_parity_for_test
        .store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(commit_breaking["committed"], true);
    assert_eq!(commit_breaking["contract_watcher_events"], 2);

    // 5a. SSE received 2 `contract.upstream_changed` events
    let mut sse_cw_count = 0usize;
    while let Ok((ev_name, payload)) = sse_rx.try_recv() {
        if ev_name == "contract.upstream_changed" {
            let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(v["consumer_workspace_id"], consumer_id);
            assert_eq!(v["provider_workspace_id"], provider_id);
            sse_cw_count += 1;
        }
    }
    assert_eq!(sse_cw_count, 2);

    // 5b. Audit log recorded both changes; consumer workspace has exactly 1 `requested` ticket (for symbol watch only)
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let audit_n: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'contract.upstream_changed' AND target_id = ?1",
                params![consumer_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_n, 2);

        let consumer_tickets =
            mcp_studio_storage::tickets::list_tickets(conn.conn(), &consumer_id, None).unwrap();
        assert_eq!(consumer_tickets.len(), 1);
        assert_eq!(consumer_tickets[0].state, "requested");
        assert!(
            consumer_tickets[0]
                .title
                .contains("src/api.rs::create_order")
        );
        assert!(
            consumer_tickets[0]
                .description
                .contains("Read-only cross-workspace reference")
        );
    }

    // 6. Consumer MCP agent receives piggyback `contract.upstream_changed` notices on first call, acked on second
    let c_init = consumer_mcp
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&consumer_token), None))
        .await
        .unwrap();
    assert_eq!(c_init.status(), StatusCode::OK);
    let c_hdr_sid = c_init
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let call_consumer = |id: u64, body_sid: Option<String>| {
        let app = consumer_mcp.clone();
        let tok = consumer_token.clone();
        let hsid = c_hdr_sid.clone();
        async move {
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ticket.list",
                    "arguments": {
                        "session_id": body_sid
                    }
                }
            });
            app.oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("host", HOST)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {tok}"))
                    .header(mcp::SESSION_HEADER, hsid)
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let c_res1 = call_consumer(1, None).await;
    assert_eq!(c_res1.status(), StatusCode::OK);
    let c_body1 = json_body(c_res1).await;
    let c_body_sid = c_body1["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let notices1 = c_body1["result"]["notices"].as_array().unwrap();
    let cw_notices1: Vec<&serde_json::Value> = notices1
        .iter()
        .filter(|n| n["kind"] == "contract.upstream_changed")
        .collect();
    assert_eq!(
        cw_notices1.len(),
        2,
        "expected 2 piggyback contract notices"
    );

    let c_res2 = call_consumer(2, Some(c_body_sid)).await;
    assert_eq!(c_res2.status(), StatusCode::OK);
    let c_body2 = json_body(c_res2).await;
    let cw_notices2: Vec<&serde_json::Value> = c_body2["result"]["notices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "contract.upstream_changed")
        .collect();
    assert_eq!(
        cw_notices2.len(),
        0,
        "contract notices must be acked after delivery"
    );

    // 7. Hard D21 isolation: consumer token rejected on provider MCP endpoint (zero cross-workspace write)
    let cross_write = provider_mcp
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&consumer_token), None))
        .await
        .unwrap();
    assert!(
        matches!(
            cross_write.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "consumer token must be rejected on provider workspace: {}",
        cross_write.status()
    );
    assert!(!mcp_studio_core::policy::allow_cross_workspace(
        &consumer_id,
        &provider_id,
        "buffer.commit",
        true,
        true
    ));

    // Keep provider_token used to avoid unused-variable warnings
    assert!(!provider_token.is_empty());

    std::fs::remove_dir_all(&base_dir).ok();
}

#[tokio::test]
async fn t37_2_mcp_http_claim_rejected_emits_sse_and_structured_data() {
    use mcp_studio_core::capability::{
        EffortEstimate, ProviderPolicy, ReasoningEffort, TicketRequirements,
    };

    let (state, token) = bearer_state(&["tools:read", "tickets:read", "tickets:write"]);
    state.runtime.start_queue();

    let ws_id = auth::default_workspace();
    let ticket_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::tickets::create_ticket_with_manifest_and_requirements(
            db.conn(),
            ws_id,
            "Restricted on-prem security ticket",
            "Requires verified on-prem high-reasoning model with 128k context and 4h window.",
            None,
            "[]",
            "[]",
            &TicketRequirements {
                effort_estimate: EffortEstimate::M,
                min_context: 128_000,
                min_reasoning: ReasoningEffort::High,
                provider_policy: ProviderPolicy::OnPremOnly,
                expertise_refs: vec![".knowledges/threat-model.md".into()],
                env_requirements: vec!["mlock".into()],
                completion_proof: "cargo test --workspace".into(),
                min_track_record: 0.0,
                require_probe: false,
                probe_id: None,
            },
            None,
            now_ms(),
        )
        .unwrap()
        .id
    };

    let mcp_app = mcp_router(state.max_body).with_state(state.clone());
    let mut sse_rx = state.control.subscribe_events();

    // 1. Initialize MCP session
    let init_res = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let hdr_sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // 2. Attempt flat ticket.claim without meeting capability requirements
    let claim_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ticket.claim",
            "arguments": {
                "session_id": serde_json::Value::Null,
                "ticket_id": ticket_id
            }
        }
    });
    let res = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(claim_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["error"]["code"], -32000, "{body}");
    assert_eq!(
        body["error"]["data"]["code"], "capability_rejected",
        "{body}"
    );
    let body_sid = body["error"]["data"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rejections = body["error"]["data"]["rejections"].as_array().unwrap();
    assert!(
        rejections
            .iter()
            .any(|r| r["code"] == "insufficient_window"),
        "{body}"
    );
    assert!(
        rejections
            .iter()
            .any(|r| r["code"] == "missing_expertise_read"),
        "{body}"
    );
    assert!(
        rejections
            .iter()
            .any(|r| r["code"] == "missing_env_requirement"),
        "{body}"
    );
    assert!(
        rejections.iter().any(|r| r["code"] == "manifest_required"),
        "{body}"
    );
    assert_eq!(
        body["error"]["data"]["window_behavior"]["mode"],
        "hold_and_pause"
    );

    // 3. Verify SSE event `claim.rejected` emitted with structured details
    let mut saw_claim_rejected = false;
    while let Ok((ev_name, payload)) = sse_rx.try_recv() {
        if ev_name == "claim.rejected" {
            let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(v["event"], "claim.rejected");
            assert_eq!(v["workspace_id"], ws_id);
            assert_eq!(v["session_id"], body_sid);
            assert_eq!(v["ticket_id"], ticket_id);
            assert_eq!(v["code"], "capability_rejected");
            assert_eq!(v["window_behavior"]["mode"], "hold_and_pause");
            assert!(v["rejections"].as_array().unwrap().len() >= 4);
            let event_id = v["event_id"].as_str().unwrap();
            assert!(
                event_id.starts_with("a_"),
                "unexpected event_id: {event_id}"
            );
            saw_claim_rejected = true;
            break;
        }
    }
    assert!(saw_claim_rejected, "expected claim.rejected SSE event");

    // 4. Verify rejection audit persisted even though claim tx rolled back
    let audit_cnt: i64 = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim_rejected'",
                rusqlite::params![ws_id, ticket_id],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(audit_cnt, 1);

    // 5. Verify grouped invocation (`group.tickets` -> `action: "ticket.claim"`) also emits `claim.rejected`
    let grouped_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "group.tickets",
            "arguments": {
                "action": "ticket.claim",
                "arguments": {
                    "session_id": body_sid,
                    "ticket_id": ticket_id
                }
            }
        }
    });
    let g_res = mcp_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(grouped_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(g_res.status(), StatusCode::OK);
    let g_body = json_body(g_res).await;
    assert_eq!(
        g_body["error"]["data"]["code"], "capability_rejected",
        "{g_body}"
    );

    let mut saw_grouped_sse = false;
    while let Ok((ev_name, payload)) = sse_rx.try_recv() {
        if ev_name == "claim.rejected" {
            let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(v["ticket_id"], ticket_id);
            saw_grouped_sse = true;
            break;
        }
    }
    assert!(
        saw_grouped_sse,
        "expected claim.rejected SSE event for grouped ticket.claim"
    );
}

#[tokio::test]
async fn f42_asset_dual_scope_copy_and_native_image_block() {
    use sha2::{Digest, Sha256};

    fn decode_base64_rfc4648(input: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() * 3 / 4);
        let bytes = input.as_bytes();
        assert_eq!(bytes.len() % 4, 0, "base64 length must be multiple of 4");
        let val = |b: u8| -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                other => panic!("invalid base64 char: {other}"),
            }
        };
        for chunk in bytes.as_chunks::<4>().0 {
            let a = val(chunk[0]);
            let b = val(chunk[1]);
            let pad_c = chunk[2] == b'=';
            let pad_d = chunk[3] == b'=';
            out.push((a << 2) | (b >> 4));
            if !pad_c {
                let c = val(chunk[2]);
                out.push(((b & 0x0F) << 4) | (c >> 2));
                if !pad_d {
                    let d = val(chunk[3]);
                    out.push(((c & 0x03) << 6) | d);
                }
            }
        }
        out
    }

    let proj_dir = std::env::temp_dir().join(format!(
        "mcp-studio-f42-http-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let img_dir = proj_dir.join(".specs/raw-assets/images");
    std::fs::create_dir_all(&img_dir).unwrap();
    // Valid PNG signature + >512 bytes of binary payload so base64 exceeds default_max_tool_answer_chars=512.
    let mut png_bytes: Vec<u8> = b"\x89PNG\r\n\x1a\n".to_vec();
    for i in 0_u32..600 {
        png_bytes.push(((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8);
    }
    let src_png = img_dir.join("hero.png");
    std::fs::write(&src_png, &png_bytes).unwrap();
    let expected_sha = hex::encode(Sha256::digest(&png_bytes));

    let (state, full_token) = bearer_state(&[
        "tools:read",
        "virtual:write",
        "knowledges:read",
        "tickets:read",
        "tickets:write",
    ]);
    // Set smallest allowed output budget (512 chars) to prove image blocks bypass truncation.
    state.runtime.set_output_budgets(512, 512);
    state.runtime.start_queue();

    let ws_id = auth::default_workspace();
    let (vw_only_token, kr_only_token, ticket_id) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                knowledge_dir: Some(".specs".to_string()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
        let vw = mcp_studio_storage::auth::create_token(
            conn.conn(),
            ws_id,
            &[
                "tools:read".to_string(),
                "virtual:write".to_string(),
                "tickets:read".to_string(),
                "tickets:write".to_string(),
            ],
            None,
            1,
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext;
        let kr = mcp_studio_storage::auth::create_token(
            conn.conn(),
            ws_id,
            &["tools:read".to_string(), "knowledges:read".to_string()],
            None,
            1,
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext;
        let t = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn.conn(),
            ws_id,
            "Publish hero asset",
            "Copy .specs/raw-assets/images/hero.png to public/hero.png",
            None,
            r#"[{"op":"create","path":"public/hero.png"}]"#,
            "[]",
            None,
            now_ms(),
        )
        .unwrap();
        (vw, kr, t.id)
    };

    let mcp_app = mcp_router(state.max_body).with_state(state.clone());
    let rpc = |token: String, sid: Option<String>, payload: serde_json::Value| {
        let app = mcp_app.clone();
        async move {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"));
            if let Some(s) = sid {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            app.oneshot(b.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap()
        }
    };
    let init_sid = |token: String| {
        let app = mcp_app.clone();
        async move {
            let res = app
                .oneshot(request(Method::POST, "/mcp", Some(&token), None))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            res.headers()
                .get(mcp::SESSION_HEADER)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        }
    };

    let full_sid = init_sid(full_token.clone()).await;
    let vw_sid = init_sid(vw_only_token.clone()).await;
    let kr_sid = init_sid(kr_only_token.clone()).await;

    // 1. Grouped tools/list for full scope exposes group.assets with 6 actions and no write/delete.
    let list_full = json_body(
        rpc(
            full_token.clone(),
            Some(full_sid.clone()),
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
        )
        .await,
    )
    .await;
    let grp_assets = list_full["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "group.assets")
        .expect("group.assets must appear for full scope");
    let actions: Vec<&str> = grp_assets["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        actions,
        vec![
            "asset.list",
            "asset.meta",
            "asset.read",
            "asset.extract",
            "asset.video_frames",
            "asset.copy",
        ]
    );
    assert!(!actions.contains(&"asset.write"));
    assert!(!actions.contains(&"asset.delete"));

    // 2. virtual:write WITHOUT knowledges:read cannot see group.assets or invoke asset.copy (direct, grouped, or batch).
    let list_vw = json_body(
        rpc(
            vw_only_token.clone(),
            Some(vw_sid.clone()),
            serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        )
        .await,
    )
    .await;
    assert!(
        !list_vw["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "group.assets"),
        "virtual:write without knowledges:read must not see group.assets"
    );

    let direct_vw = rpc(
        vw_only_token.clone(),
        Some(vw_sid.clone()),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "asset.copy",
                "arguments": {
                    "session_id": serde_json::Value::Null,
                    "ticket_id": ticket_id,
                    "source_path": ".specs/raw-assets/images/hero.png",
                    "dest_path": "public/hero.png"
                }
            }
        }),
    )
    .await;
    assert_eq!(direct_vw.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(direct_vw).await["error"]["data"]["code"],
        "forbidden"
    );

    let grouped_vw = rpc(
        vw_only_token.clone(),
        Some(vw_sid.clone()),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "group.assets",
                "arguments": {
                    "session_id": serde_json::Value::Null,
                    "action": "asset.copy",
                    "arguments": {
                        "ticket_id": ticket_id,
                        "source_path": ".specs/raw-assets/images/hero.png",
                        "dest_path": "public/hero.png"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(grouped_vw.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(grouped_vw).await["error"]["data"]["code"],
        "forbidden"
    );

    let batch_vw = rpc(
        vw_only_token.clone(),
        Some(vw_sid.clone()),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "batch.exec",
                "arguments": {
                    "session_id": serde_json::Value::Null,
                    "steps": [{
                        "name": "asset.copy",
                        "arguments": {
                            "ticket_id": ticket_id,
                            "source_path": ".specs/raw-assets/images/hero.png",
                            "dest_path": "public/hero.png"
                        }
                    }]
                }
            }
        }),
    )
    .await;
    assert_eq!(batch_vw.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(batch_vw).await["error"]["data"]["code"],
        "forbidden"
    );

    // 3. knowledges:read WITHOUT virtual:write cannot call asset.copy, but CAN call asset.read and get untruncated native image block.
    let copy_kr = rpc(
        kr_only_token.clone(),
        Some(kr_sid.clone()),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "asset.copy",
                "arguments": {
                    "session_id": serde_json::Value::Null,
                    "ticket_id": ticket_id,
                    "source_path": ".specs/raw-assets/images/hero.png",
                    "dest_path": "public/hero.png"
                }
            }
        }),
    )
    .await;
    assert_eq!(copy_kr.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(copy_kr).await["error"]["data"]["code"],
        "forbidden"
    );

    let read_res = rpc(
        kr_only_token.clone(),
        Some(kr_sid.clone()),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "group.assets",
                "arguments": {
                    "session_id": serde_json::Value::Null,
                    "action": "asset.read",
                    "arguments": {
                        "path": ".specs/raw-assets/images/hero.png"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(read_res.status(), StatusCode::OK);
    let read_body = json_body(read_res).await;
    let content = read_body["result"]["content"].as_array().unwrap();
    assert!(
        content.len() >= 2,
        "expected text + image blocks: {read_body}"
    );
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/png");
    let img_b64 = content[1]["data"].as_str().unwrap();
    assert!(
        img_b64.len() > 512,
        "image base64 must stay untruncated past max_tool_answer_chars=512 (len={})",
        img_b64.len()
    );
    assert_eq!(decode_base64_rfc4648(img_b64), png_bytes);

    // 4. Full scope claims the ticket and copies hero.png one-way via group.assets.
    let claim_body = json_body(
        rpc(
            full_token.clone(),
            Some(full_sid.clone()),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "group.tickets",
                    "arguments": {
                        "session_id": serde_json::Value::Null,
                        "action": "ticket.claim",
                        "arguments": { "ticket_id": ticket_id }
                    }
                }
            }),
        )
        .await,
    )
    .await;
    let claim_json: serde_json::Value =
        serde_json::from_str(claim_body["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let agent_sid = claim_json["session_id"].as_str().unwrap().to_string();

    let copy_body = json_body(
        rpc(
            full_token.clone(),
            Some(full_sid.clone()),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "group.assets",
                    "arguments": {
                        "session_id": agent_sid,
                        "action": "asset.copy",
                        "arguments": {
                            "ticket_id": ticket_id,
                            "source_path": ".specs/raw-assets/images/hero.png",
                            "dest_path": "public/hero.png"
                        }
                    }
                }
            }),
        )
        .await,
    )
    .await;
    let copy_text = copy_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("expected result text, got: {copy_body}"));
    let copy_payload: serde_json::Value = serde_json::from_str(copy_text).unwrap();
    assert_eq!(copy_payload["dest_path"], "public/hero.png", "{copy_body}");
    assert_eq!(copy_payload["sha256"], expected_sha);
    assert_eq!(copy_payload["replaced"], false);
    assert_eq!(copy_payload["renamed"], false);
    assert_eq!(
        std::fs::read(proj_dir.join("public/hero.png")).unwrap(),
        png_bytes
    );
    assert_eq!(std::fs::read(&src_png).unwrap(), png_bytes);

    // 5. Reject copying back into custom knowledge_dir (`.specs/`).
    let bad_copy_body = json_body(
        rpc(
            full_token.clone(),
            Some(full_sid.clone()),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "group.assets",
                    "arguments": {
                        "session_id": agent_sid,
                        "action": "asset.copy",
                        "arguments": {
                            "ticket_id": ticket_id,
                            "source_path": ".specs/raw-assets/images/hero.png",
                            "dest_path": ".specs/stolen.png"
                        }
                    }
                }
            }),
        )
        .await,
    )
    .await;
    assert_eq!(
        bad_copy_body["error"]["data"]["code"], "boundary_violation",
        "{bad_copy_body}"
    );

    // 6. Verify edit_provenance (binary summary, no lossy UTF-8 dump) & audit_log recorded.
    let (prov_op, prov_diff, audit_cnt): (String, String, i64) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let (op, diff): (String, String) = conn
            .conn()
            .query_row(
                "SELECT op, unified_diff FROM edit_provenance
                 WHERE workspace_id = ?1 AND ticket_id = ?2 AND path = 'public/hero.png'
                 ORDER BY id DESC LIMIT 1",
                params![ws_id, ticket_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let cnt: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND action = 'raw_asset.copy'",
                params![ws_id],
                |r| r.get(0),
            )
            .unwrap();
        (op, diff, cnt)
    };
    assert_eq!(prov_op, "published");
    assert!(
        prov_diff.starts_with("[binary asset copied:"),
        "{prov_diff}"
    );
    assert_eq!(audit_cnt, 1);

    let _ = std::fs::remove_dir_all(&proj_dir);
}

#[tokio::test]
async fn aud_a2_02_workspace_headers_fail_closed_on_corrupt_json_and_db_error() {
    let (state, token) = bearer_state(&["tools:read"]);
    let ws_id = auth::default_workspace();
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::set_headers(
            db.conn(),
            ws_id,
            Some(r#"{"X-Studio-Ws":"dev"}"#),
            Some("not-valid-json"),
            10,
        )
        .unwrap();
    }
    let app = mcp_router(state.max_body).with_state(state.clone());

    let res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::set_headers(
            db.conn(),
            ws_id,
            Some("not-valid-json"),
            Some(r#"["X-Client-Key"]"#),
            11,
        )
        .unwrap();
    }
    let res = app
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
    }
    let (err_res, _) = workspace_headers(&state.runtime, ws_id).unwrap_err();
    assert_eq!(err_res.status, 500);
    assert_eq!(err_res.body["error"]["code"], -32603);
}

#[tokio::test]
async fn t_debt_4_resource_base_fails_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    // 1. Missing `tunnel_config`: `resource_base`, MCP POST, protected-resource metadata,
    //    and OAuth authorization server metadata must all fail closed with 500.
    let (state, token) = bearer_state(&["tools:read"]);
    let ws_id = auth::default_workspace().to_string();
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::set_workspace_auth_methods(
            db.conn(),
            &ws_id,
            &[mcp_studio_storage::auth::AuthMethodConfig {
                method: "oauth".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: now_ms(),
            }],
            now_ms(),
        )
        .unwrap();
        db.conn().execute("DROP TABLE tunnel_config", []).unwrap();
    }
    let app = mcp_router(state.max_body).with_state(state.clone());

    assert!(resource_base(&state, &ws_id).is_err());
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );

    let post_res = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(post_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let post_j = json_body(post_res).await;
    assert_eq!(post_j["error"]["code"], -32603);
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );

    let prm_res = app
        .oneshot(request(
            Method::GET,
            "/.well-known/oauth-protected-resource",
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(prm_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        3
    );

    let as_meta_res =
        crate::oauth_provider::authorization_server_metadata(State(state.clone()), ws_id.clone())
            .await;
    assert_eq!(as_meta_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let as_meta_j = json_body(as_meta_res).await;
    assert_eq!(as_meta_j["error"]["code"], "server_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        4
    );

    // 2. Missing `workspaces`: `resource_base` and MCP POST must fail closed instead of
    //    silently falling back to a loopback origin.
    let (state2, token2) = bearer_state(&["tools:read"]);
    let ws2 = auth::default_workspace().to_string();
    {
        let db = mcp_studio_core::lock(&state2.runtime.db);
        db.conn().execute("DROP TABLE workspaces", []).unwrap();
    }
    let app2 = mcp_router(state2.max_body).with_state(state2.clone());

    assert!(resource_base(&state2, &ws2).is_err());
    assert_eq!(
        state2
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        1
    );

    let post_res2 = app2
        .oneshot(request(Method::POST, "/mcp", Some(&token2), None))
        .await
        .unwrap();
    assert_eq!(post_res2.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let post_j2 = json_body(post_res2).await;
    assert_eq!(post_j2["error"]["code"], -32603);
    assert_eq!(
        state2
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn c1_lsp_exec_gates_fail_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    // 1. Missing `mcp_session_delegations`: verify both direct helpers and end-to-end
    //    `POST /mcp` (`initialize` and `tools/call` with a body UUID) fail closed with 500 / db_error
    //    rather than masking the SQLite error as HTTP 400 in `is_active_persisted_session`.
    let (state, token) = bearer_state(&["tools:read", "tickets:read"]);
    let ws_id = auth::default_workspace().to_string();
    let agent_sid = "c1c1c1c1-9999-4333-8444-555555555555";
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("lsp".into()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    seed_test_session(&state, agent_sid);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();
    }

    let del_direct_err =
        check_lsp_exec_gate(&state, &ws_id, "symbol.list", agent_sid, now_ms()).unwrap_err();
    assert_eq!(del_direct_err.status, 500);
    assert_eq!(del_direct_err.code, "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );
    let del_direct_resp = auth_denied(del_direct_err);
    assert_eq!(del_direct_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let del_direct_j = json_body(del_direct_resp).await;
    assert_eq!(del_direct_j["error"]["code"], -32603);
    assert_eq!(del_direct_j["error"]["data"]["code"], "db_error");

    let del_principal = auth::Principal {
        workspace_id: ws_id.clone(),
        subject: "test-c1".into(),
        scopes: vec!["tools:read".into()],
        kind: auth::PrincipalKind::Bearer,
        single_session: false,
        client_id: None,
    };
    let del_batch_args = serde_json::json!({
        "steps": [
            { "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }
        ]
    });
    let del_batch_err = check_batch_steps_auth(
        &state,
        &del_principal,
        "agent-c1",
        agent_sid,
        now_ms(),
        Some(&del_batch_args),
    )
    .unwrap_err();
    assert_eq!(del_batch_err.status, 500);
    assert_eq!(del_batch_err.code, "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );
    let del_batch_resp = auth_denied(del_batch_err);
    assert_eq!(del_batch_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let del_batch_j = json_body(del_batch_resp).await;
    assert_eq!(del_batch_j["error"]["code"], -32603);
    assert_eq!(del_batch_j["error"]["data"]["code"], "db_error");

    let app = mcp_router(state.max_body).with_state(state.clone());
    let init_uuid_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "session_id": agent_sid,
        }
    });
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(init_uuid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let init_j = json_body(init_resp).await;
    assert_eq!(init_j["error"]["code"], -32603);
    assert_eq!(init_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        3
    );

    let call_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "symbol.list",
            "arguments": { "session_id": agent_sid, "path": "scripts/player.gd" }
        }
    });
    let call_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let call_j = json_body(call_resp).await;
    assert_eq!(call_j["error"]["code"], -32603);
    assert_eq!(call_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        4
    );

    // Absent workspace (`Ok(None)`) is distinct from DB error and leaves `persist_errors` unchanged.
    assert!(
        check_lsp_exec_gate(
            &state,
            "ws-does-not-exist",
            "symbol.list",
            agent_sid,
            now_ms()
        )
        .is_ok()
    );
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        4
    );

    // 2. Missing `workspace_http_policy`: `check_lsp_exec_gate` and `check_batch_steps_auth`
    //    both fail closed with status 500 / `db_error` (mapped by `auth_denied` to `-32603`).
    let (state2, _) = bearer_state(&["tools:read", "tickets:read"]);
    let ws2 = auth::default_workspace().to_string();
    {
        let conn = mcp_studio_core::lock(&state2.runtime.db);
        conn.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
    }
    let direct_err =
        check_lsp_exec_gate(&state2, &ws2, "symbol.list", agent_sid, now_ms()).unwrap_err();
    assert_eq!(direct_err.status, 500);
    assert_eq!(direct_err.code, "db_error");
    assert_eq!(
        state2
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        1
    );
    let direct_resp = auth_denied(direct_err);
    assert_eq!(direct_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let direct_j = json_body(direct_resp).await;
    assert_eq!(direct_j["error"]["code"], -32603);
    assert_eq!(direct_j["error"]["data"]["code"], "db_error");

    let principal = auth::Principal {
        workspace_id: ws2,
        subject: "test-c1".into(),
        scopes: vec!["tools:read".into()],
        kind: auth::PrincipalKind::Bearer,
        single_session: false,
        client_id: None,
    };
    let batch_args = serde_json::json!({
        "steps": [
            { "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }
        ]
    });
    let batch_err = check_batch_steps_auth(
        &state2,
        &principal,
        "agent-c1",
        agent_sid,
        now_ms(),
        Some(&batch_args),
    )
    .unwrap_err();
    assert_eq!(batch_err.status, 500);
    assert_eq!(batch_err.code, "db_error");
    assert_eq!(
        state2
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn t_sh_3_http_session_cors_and_health_fail_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    // 1. Healthy DB: unknown UUID still returns HTTP 400 (`-32602`), and absent workspace
    //    in `evaluate_workspace_cors` returns `Ok` without incrementing `persist_errors`.
    let (state, token) = bearer_state(&["tools:read", "tickets:read"]);
    state.runtime.start_queue();
    let ws_id = auth::default_workspace().to_string();
    let app = mcp_router(state.max_body).with_state(state.clone());

    assert!(
        !is_active_persisted_session(
            &state,
            &ws_id,
            "00000000-0000-4000-8000-000000000000",
            now_ms()
        )
        .unwrap()
    );
    let unknown_list = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": { "session_id": "00000000-0000-4000-8000-000000000000" }
    });
    let unknown_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(unknown_list.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::BAD_REQUEST);
    let unknown_j = json_body(unknown_resp).await;
    assert_eq!(unknown_j["error"]["code"], -32602);

    let mut origin_headers = HeaderMap::new();
    origin_headers.insert(
        axum::http::header::ORIGIN,
        axum::http::HeaderValue::from_static("https://foreign.example"),
    );
    let absent_cors =
        evaluate_workspace_cors(&state, "ws-does-not-exist", &origin_headers, false).unwrap();
    assert!(!absent_cors.allowed);
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        0
    );

    // 2. Bind a transport `Mcp-Session-Id` header to a persisted UUID, then drop
    //    `mcp_session_delegations`: both `tools/list` (body UUID) and `tools/call`
    //    (`session_id: null` with bound header) must fail closed with 500 / db_error.
    let init_resp = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let hdr_sid = init_resp
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let claim_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "workflow.status", "arguments": { "session_id": null } }
    });
    let claim_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(claim_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), StatusCode::OK);
    let claim_j = json_body(claim_resp).await;
    let bound_uuid = claim_j["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();
    }

    assert!(is_active_persisted_session(&state, &ws_id, &bound_uuid, now_ms()).is_err());
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );

    let list_uuid_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": { "session_id": &bound_uuid }
    });
    let list_err_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(list_uuid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let list_err_j = json_body(list_err_resp).await;
    assert_eq!(list_err_j["error"]["code"], -32603);
    assert_eq!(list_err_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );

    let null_bound_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(claim_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(null_bound_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let null_bound_j = json_body(null_bound_resp).await;
    assert_eq!(null_bound_j["error"]["code"], -32603);
    assert_eq!(null_bound_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        3
    );

    // 3. `peek_single_session_id` fails closed when `oauth_single_session_grants` or
    //    `mcp_session_delegations` is missing.
    let (ss_state, _) = bearer_state(&["tools:read", "tickets:read"]);
    let ss_ws = auth::default_workspace().to_string();
    let ss_principal = auth::Principal {
        workspace_id: ss_ws.clone(),
        subject: "oauth:user:1".into(),
        scopes: vec!["tools:read".into()],
        kind: auth::PrincipalKind::OAuth,
        single_session: true,
        client_id: Some("cli-tsh3".into()),
    };
    {
        let conn = mcp_studio_core::lock(&ss_state.runtime.db);
        let now = now_ms();
        let res = mcp_studio_storage::mcp_sessions::resolve_workspace_single_session(
            conn.conn(),
            &ss_ws,
            &ss_principal.subject,
            "cli-tsh3",
            Some("tsh3-agent"),
            mcp::PROTOCOL_VERSION,
            now,
        )
        .unwrap();
        assert!(!res.session_key.is_empty());
    }
    assert!(
        peek_single_session_id(&ss_state, &ss_principal, now_ms())
            .unwrap()
            .is_some()
    );
    {
        let conn = mcp_studio_core::lock(&ss_state.runtime.db);
        conn.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();
    }
    assert!(peek_single_session_id(&ss_state, &ss_principal, now_ms()).is_err());
    assert_eq!(
        ss_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        1
    );
    {
        let conn = mcp_studio_core::lock(&ss_state.runtime.db);
        conn.conn()
            .execute("DROP TABLE oauth_single_session_grants", [])
            .unwrap();
    }
    assert!(peek_single_session_id(&ss_state, &ss_principal, now_ms()).is_err());
    assert_eq!(
        ss_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        2
    );

    // 4. `evaluate_workspace_cors` fails closed on corrupt `cors_json`, corrupt
    //    `require_headers_json`, missing `tunnel_config`, and missing `workspaces`.
    let (cors_state, cors_token) = bearer_state(&["tools:read"]);
    let cors_ws = auth::default_workspace().to_string();
    let cors_app = mcp_router(cors_state.max_body).with_state(cors_state.clone());
    {
        let conn = mcp_studio_core::lock(&cors_state.runtime.db);
        mcp_studio_storage::workspaces::set_cors(conn.conn(), &cors_ws, "{not-json", now_ms())
            .unwrap();
    }
    let opt_bad_cors = cors_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_bad_cors.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        opt_bad_cors
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );
    let post_bad_cors = cors_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://example.com")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {cors_token}"))
                .body(initialize_body())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_bad_cors.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let post_bad_cors_j = json_body(post_bad_cors).await;
    assert_eq!(post_bad_cors_j["error"]["code"], -32603);
    assert_eq!(post_bad_cors_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        cors_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        2
    );

    {
        let conn = mcp_studio_core::lock(&cors_state.runtime.db);
        mcp_studio_storage::workspaces::set_cors(
            conn.conn(),
            &cors_ws,
            r#"{"mode":"auto"}"#,
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::workspaces::set_headers(
            conn.conn(),
            &cors_ws,
            None,
            Some("{not-json"),
            now_ms(),
        )
        .unwrap();
    }
    cors_state.runtime.invalidate_workspace_meta(&cors_ws);
    let oauth_bad_req = cors_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-protected-resource")
                .header("host", HOST)
                .header("origin", "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oauth_bad_req.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        oauth_bad_req
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );
    assert_eq!(
        cors_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        3
    );

    {
        let conn = mcp_studio_core::lock(&cors_state.runtime.db);
        mcp_studio_storage::workspaces::set_headers(
            conn.conn(),
            &cors_ws,
            None,
            Some("[]"),
            now_ms(),
        )
        .unwrap();
        conn.conn().execute("DROP TABLE tunnel_config", []).unwrap();
    }
    cors_state.runtime.invalidate_workspace_meta(&cors_ws);
    let opt_no_tunnel = cors_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_no_tunnel.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        cors_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        4
    );

    // 5. `workspace_health_for` (`/health` and `/healthz`) fails closed on missing
    //    `workspace_runtime` or `workspaces`, and `OPTIONS /mcp` fails closed without `workspaces`.
    {
        let conn = mcp_studio_core::lock(&cors_state.runtime.db);
        conn.conn()
            .execute("DROP TABLE workspace_runtime", [])
            .unwrap();
    }
    let health_no_rt = cors_app
        .clone()
        .oneshot(request(Method::GET, "/health", None, None))
        .await
        .unwrap();
    assert_eq!(health_no_rt.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let health_no_rt_j = json_body(health_no_rt).await;
    assert_eq!(health_no_rt_j["error"]["code"], "db_error");
    assert_eq!(
        cors_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        5
    );

    {
        let conn = mcp_studio_core::lock(&cors_state.runtime.db);
        conn.conn().execute("DROP TABLE workspaces", []).unwrap();
    }
    cors_state.runtime.invalidate_workspace_meta(&cors_ws);
    let healthz_no_ws = cors_app
        .clone()
        .oneshot(request(Method::GET, "/healthz", None, None))
        .await
        .unwrap();
    assert_eq!(healthz_no_ws.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let healthz_no_ws_j = json_body(healthz_no_ws).await;
    assert_eq!(healthz_no_ws_j["error"]["code"], "db_error");

    let opt_no_ws = cors_app
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_no_ws.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        cors_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        7
    );
}

#[tokio::test]
async fn t_sh_4_http_policy_quota_and_delegation_gates_fail_closed_on_db_errors() {
    use std::sync::atomic::Ordering;

    // 1. Direct `POST /mcp` (`tools/call`) fails closed with 500 / db_error specifically at
    //    `evaluate_policy_dsl` when `policy_dsl_json` is unavailable while CORS/header lookups still succeed.
    let (state, token) = bearer_state(&[
        "tools:read",
        "tickets:read",
        "tickets:write",
        "knowledges:write",
    ]);
    let ws_id = auth::default_workspace().to_string();
    let sid = "00000000-0000-4000-8000-000000000044";
    seed_test_session(&state, sid);
    let app = mcp_router(state.max_body).with_state(state.clone());

    let call_status = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "workflow.status",
            "arguments": { "session_id": sid }
        }
    });
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute(
                "ALTER TABLE workspace_http_policy DROP COLUMN policy_dsl_json",
                [],
            )
            .unwrap();
    }
    let pol_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(call_status.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let pol_j = json_body(pol_resp).await;
    assert_eq!(pol_j["error"]["code"], -32603);
    assert_eq!(pol_j["error"]["data"]["code"], "db_error");
    assert!(
        pol_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("failed to load workspace policy DSL"),
        "expected evaluate_policy_dsl failure, got: {pol_j}"
    );
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        1
    );

    let batch_pol_principal = auth::Principal {
        workspace_id: ws_id.clone(),
        subject: "test-sh4-pol".into(),
        scopes: vec!["tools:read".into(), "tickets:read".into()],
        kind: auth::PrincipalKind::Bearer,
        single_session: false,
        client_id: None,
    };
    let batch_pol_args = serde_json::json!({
        "steps": [{ "name": "workflow.status", "arguments": {} }]
    });
    let batch_pol_err = check_batch_steps_auth(
        &state,
        &batch_pol_principal,
        "agent-sh4",
        sid,
        now_ms(),
        Some(&batch_pol_args),
    )
    .unwrap_err();
    assert_eq!(batch_pol_err.status, 500);
    assert_eq!(batch_pol_err.code, "db_error");
    assert!(
        batch_pol_err
            .message
            .contains("failed to load workspace policy DSL")
    );
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );

    // 2. Direct `POST /mcp` (`tools/call`) fails closed with 500 / db_error when
    //    `workspace_quotas` is missing (`check_workspace_quota`).
    let (q_state, q_token) = bearer_state(&["tools:read", "tickets:read"]);
    seed_test_session(&q_state, sid);
    {
        let conn = mcp_studio_core::lock(&q_state.runtime.db);
        conn.conn()
            .execute("DROP TABLE workspace_quotas", [])
            .unwrap();
    }
    let q_app = mcp_router(q_state.max_body).with_state(q_state.clone());
    let q_resp = q_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {q_token}"))
                .body(Body::from(call_status.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let q_j = json_body(q_resp).await;
    assert_eq!(q_j["error"]["code"], -32603);
    assert_eq!(q_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        q_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        1
    );

    // 3. `check_knowledge_write_gate`, `check_ticket_create_gate`, and `check_batch_steps_auth`
    //    fail closed with 500 / db_error when `mcp_session_delegations` is missing.
    let (d_state, _) = bearer_state(&["tools:read", "knowledges:write", "tickets:write"]);
    seed_test_session(&d_state, sid);
    {
        let conn = mcp_studio_core::lock(&d_state.runtime.db);
        conn.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();
    }
    let kw_err =
        check_knowledge_write_gate(&d_state, &ws_id, "knowledge.write", sid, now_ms()).unwrap_err();
    assert_eq!(kw_err.status, 500);
    assert_eq!(kw_err.code, "db_error");
    let tc_err =
        check_ticket_create_gate(&d_state, &ws_id, "ticket.create", sid, now_ms()).unwrap_err();
    assert_eq!(tc_err.status, 500);
    assert_eq!(tc_err.code, "db_error");
    let principal = auth::Principal {
        workspace_id: ws_id.clone(),
        subject: "test-sh4".into(),
        scopes: vec![
            "tools:read".into(),
            "knowledges:write".into(),
            "tickets:write".into(),
        ],
        kind: auth::PrincipalKind::Bearer,
        single_session: false,
        client_id: None,
    };
    let batch_kw = serde_json::json!({
        "steps": [{ "name": "knowledge.write", "arguments": { "path": "x.md", "content": "hi" } }]
    });
    let batch_kw_err = check_batch_steps_auth(
        &d_state,
        &principal,
        "agent-sh4",
        sid,
        now_ms(),
        Some(&batch_kw),
    )
    .unwrap_err();
    assert_eq!(batch_kw_err.status, 500);
    assert_eq!(batch_kw_err.code, "db_error");
    assert_eq!(
        d_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        3
    );
}

#[tokio::test]
async fn t_sh_11_profile_resource_identity_and_upstream_gate_fail_closed() {
    use std::sync::atomic::Ordering;

    let (state, token) = bearer_state(&["tools:read"]);
    let ws_id = auth::default_workspace().to_string();
    let app = mcp_router(state.max_body).with_state(state.clone());

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        db.conn().execute("DROP TABLE user_profile", []).unwrap();
    }
    assert!(build_active_profile_resource(&state.runtime, &ws_id).is_err());
    assert!(workspace_identity(&state.runtime, &ws_id).is_err());
    assert_eq!(
        state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
        2
    );

    let init_resp = app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let init_j = json_body(init_resp).await;
    assert_eq!(init_j["error"]["code"], -32603);
    assert_eq!(init_j["error"]["data"]["code"], "db_error");

    // Upstream registry failure returns 500 db_error on group.upstream call.
    let (up_state, up_token) = bearer_state(&["tools:read", "proxy:write"]);
    let sid = "00000000-0000-4000-8000-000000000011";
    seed_test_session(&up_state, sid);
    {
        let db = mcp_studio_core::lock(&up_state.runtime.db);
        db.conn()
            .execute("DROP TABLE upstream_connections", [])
            .unwrap();
    }
    let up_app = mcp_router(up_state.max_body).with_state(up_state.clone());
    let group_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "group.upstream",
            "arguments": { "session_id": sid, "action": "ext.ping" }
        }
    });
    let up_resp = up_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {up_token}"))
                .body(Body::from(group_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let up_j = json_body(up_resp).await;
    assert_eq!(up_j["error"]["code"], -32603);
    assert_eq!(up_j["error"]["data"]["code"], "db_error");
    assert_eq!(
        up_state
            .runtime
            .metrics
            .persist_errors
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn header_str_for_log_handles_absent_utf8_and_non_utf8() {
    let mut headers = HeaderMap::new();
    assert_eq!(mcp_post::header_str_for_log(&headers, "origin"), "");

    headers.insert(
        "origin",
        axum::http::HeaderValue::from_static("https://example.com"),
    );
    assert_eq!(
        mcp_post::header_str_for_log(&headers, "origin"),
        "https://example.com"
    );

    headers.insert(
        "content-type",
        axum::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
    );
    assert_eq!(
        mcp_post::header_str_for_log(&headers, "content-type"),
        "<non-utf8>"
    );
}

#[tokio::test]
async fn t_44_8_initialize_instructions_include_workspace_gates_summary() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_t44_8_init_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
    let mut prof = mcp_studio_core::profile::ProjectProfile::default();
    prof.apply_gates(mcp_studio_core::profile::WorkspaceGates {
        srp_gate: mcp_studio_core::srp::SrpGateMode::Strict,
        commit_parity_gate: false,
        lsp_diagnostic_gate: true,
        verification_gate: true,
    });
    crate::knowledges::write_project_profile_in(&dir, ".knowledges", &prof, 100).unwrap();

    let (state, token) = bearer_state(&["tools:read"]);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            auth::default_workspace(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            100,
        )
        .unwrap();
    }
    let app = mcp_router(state.max_body).with_state(state);
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": mcp::PROTOCOL_VERSION,
                            "capabilities": {},
                            "clientInfo": { "name": "test-client", "version": "1.0" }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let instr = body["result"]["instructions"].as_str().unwrap_or("");
    assert!(instr.contains("Workspace Quality Gates"), "{instr}");
    assert!(instr.contains("srp_gate=strict"), "{instr}");
    assert!(instr.contains("commit_parity_gate=off"), "{instr}");
    assert!(instr.contains("commit_comment_required"), "{instr}");
    assert!(instr.contains("auto_git_commit"), "{instr}");
    assert!(
        instr.contains("WARNING: disabled quality gates: commit_parity_gate"),
        "{instr}"
    );
    assert!(instr.contains("syntax_preflight"), "{instr}");

    mcp_studio_core::remove_temp_dir(&dir);
}

#[tokio::test]
async fn f46_web_tools_e2e_trace_one_mib_image_and_memory_pressure() {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    let proj_dir = std::env::temp_dir().join(format!(
        "mcp-studio-f46-proj-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let raw_assets_dir = proj_dir.join(".knowledges").join("raw-assets");
    std::fs::create_dir_all(&raw_assets_dir).unwrap();

    // Build an exact 1 MiB valid PNG payload (header + deterministic bytes).
    let mut one_mib_png = vec![0x42u8; 1_048_576];
    one_mib_png[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let expected_b64 = crate::tools::encode_base64_rfc4648(&one_mib_png);
    assert_eq!(expected_b64.len(), 1_398_104);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let png_bg = one_mib_png.clone();
    let server_handle = std::thread::spawn(move || {
        while !shutdown_bg.load(Ordering::Acquire) {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            };
            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            let path = req_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let (ct, body): (&str, Vec<u8>) = match path {
                "/full.png" => ("image/png", png_bg.clone()),
                "/page" => (
                    "text/html; charset=utf-8",
                    b"<html><body><p>hello f46</p></body></html>".to_vec(),
                ),
                _ => ("text/plain; charset=utf-8", b"ok".to_vec()),
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });

    let (state, job_token) = bearer_state(&["tools:read", "tools:job"]);
    let limited_token = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            auth::default_workspace(),
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::auth::create_token(
            conn.conn(),
            auth::default_workspace(),
            &["tools:read".to_string(), "virtual:write".to_string()],
            None,
            1,
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext
    };
    state.runtime.start_queue();

    // Production router wrapped with trace_mcp_http (MAX_TRACE_RESPONSE_CAPTURE = 2 MiB).
    let app = mcp_app_for_workspace(auth::default_workspace().to_string(), state.clone());
    let rpc = |token: String,
               sid_hdr: Option<String>,
               id: u64,
               method: &str,
               params: serde_json::Value| {
        let app = app.clone();
        let method = method.to_string();
        async move {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"));
            if let Some(s) = sid_hdr {
                b = b.header(mcp::SESSION_HEADER, s);
            }
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            });
            app.oneshot(b.body(Body::from(payload.to_string())).unwrap())
                .await
                .unwrap()
        }
    };

    let init_res = rpc(
        job_token.clone(),
        None,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": mcp::PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "f46-test", "version": "1.0" }
        }),
    )
    .await;
    assert_eq!(init_res.status(), StatusCode::OK);
    let job_sid_hdr = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let init_body = json_body(init_res).await;
    let instr = init_body["result"]["instructions"].as_str().unwrap_or("");
    assert!(instr.contains("12 domain group facades"), "{instr}");
    assert!(instr.contains("group.web"), "{instr}");

    // 1. tools.schema for group.web, web.fetch, and web.crawl reports required_scope = tools:job.
    let grp_schema_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        2,
        "tools/call",
        serde_json::json!({
            "name": "tools.schema",
            "arguments": { "session_id": serde_json::Value::Null, "group": "web" }
        }),
    )
    .await;
    assert_eq!(grp_schema_res.status(), StatusCode::OK);
    let grp_schema_env = json_body(grp_schema_res).await;
    let body_sid = grp_schema_env["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let grp_schema: serde_json::Value = serde_json::from_str(
        grp_schema_env["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(grp_schema["group"], "group.web");
    let schema_tools = grp_schema["tools"].as_array().unwrap();
    assert_eq!(schema_tools.len(), 2);
    for t in schema_tools {
        assert_eq!(t["required_scope"], "tools:job");
    }

    for (req_id, tool_name, expected_props) in [
        (3, "web.fetch", vec!["url", "method", "offset", "limit"]),
        (
            4,
            "web.crawl",
            vec!["url", "max_depth", "max_pages", "offset", "limit"],
        ),
    ] {
        let res = rpc(
            job_token.clone(),
            Some(job_sid_hdr.clone()),
            req_id,
            "tools/call",
            serde_json::json!({
                "name": "tools.schema",
                "arguments": { "session_id": body_sid, "tool": tool_name }
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let env = json_body(res).await;
        let parsed: serde_json::Value =
            serde_json::from_str(env["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["name"], tool_name);
        assert_eq!(parsed["required_scope"], "tools:job");
        let props = parsed["inputSchema"]["properties"].as_object().unwrap();
        for p in expected_props {
            assert!(props.contains_key(p), "tool={tool_name} missing prop={p}");
        }
    }

    // virtual:write without tools:job is denied schema lookup for web.fetch and group.web.
    let lim_init = rpc(
        limited_token.clone(),
        None,
        5,
        "initialize",
        serde_json::json!({ "protocolVersion": mcp::PROTOCOL_VERSION }),
    )
    .await;
    let lim_sid_hdr = lim_init
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let lim_denied = rpc(
        limited_token.clone(),
        Some(lim_sid_hdr),
        6,
        "tools/call",
        serde_json::json!({
            "name": "tools.schema",
            "arguments": { "session_id": serde_json::Value::Null, "tool": "web.fetch" }
        }),
    )
    .await;
    assert_eq!(lim_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(lim_denied).await["error"]["data"]["code"],
        "tool_denied"
    );

    // 2. batch.exec rejects web.fetch explicitly.
    let batch_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        7,
        "tools/call",
        serde_json::json!({
            "name": "batch.exec",
            "arguments": {
                "session_id": body_sid,
                "steps": [{ "name": "web.fetch", "arguments": { "url": "https://example.test/" } }]
            }
        }),
    )
    .await;
    assert_eq!(batch_res.status(), StatusCode::OK);
    assert_eq!(
        json_body(batch_res).await["error"]["data"]["code"],
        "invalid_params"
    );

    // Snapshot project_dir before running fetch/crawl calls.
    fn collect_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        out.push(p);
                    }
                }
            }
        }
        out.sort();
        out
    }
    let files_before = collect_files(&proj_dir);
    assert!(files_before.is_empty());

    let scheme = "http";
    let loopback_host = "127.0.0.1";
    let png_url = format!("{scheme}://{loopback_host}:{port}/full.png");
    let page_url = format!("{scheme}://{loopback_host}:{port}/page");

    // 3. Default production SSRF policy (no override) blocks loopback.
    let ssrf_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        8,
        "tools/call",
        serde_json::json!({
            "name": "group.web",
            "arguments": {
                "session_id": body_sid,
                "action": "web.fetch",
                "arguments": { "url": page_url }
            }
        }),
    )
    .await;
    assert_eq!(ssrf_res.status(), StatusCode::OK);
    assert_eq!(
        json_body(ssrf_res).await["error"]["data"]["code"],
        "unsafe_url"
    );

    // 4. Full 1 MiB PNG survives trace_mcp_http (MAX_TRACE_RESPONSE_CAPTURE = 2 MiB) intact.
    {
        let dev = mcp_studio_core::proxy::SsrfPolicy {
            allow_private_dev: true,
        };
        *mcp_studio_core::lock(&state.runtime.web_test_env_override) =
            Some((dev, Some(16 * 1024 * 1024)));
    }
    let img_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        9,
        "tools/call",
        serde_json::json!({
            "name": "group.web",
            "arguments": {
                "session_id": body_sid,
                "action": "web.fetch",
                "arguments": { "url": png_url }
            }
        }),
    )
    .await;
    assert_eq!(img_res.status(), StatusCode::OK);
    let raw_bytes = img_res.into_body().collect().await.unwrap().to_bytes();
    assert!(
        !raw_bytes.is_empty(),
        "trace_mcp_http must not strip a 1 MiB image response to empty body"
    );
    assert!(
        raw_bytes.len() < 2 * 1024 * 1024,
        "1 MiB PNG MCP envelope must stay under 2 MiB capture limit (got {} bytes)",
        raw_bytes.len()
    );
    let img_json: serde_json::Value = serde_json::from_slice(&raw_bytes).unwrap();
    let content = img_json["result"]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/png");
    assert_eq!(content[1]["data"].as_str().unwrap(), expected_b64);

    // 5. Same-origin web.crawl returns HTML content cleanly with zero files written.
    let crawl_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        10,
        "tools/call",
        serde_json::json!({
            "name": "group.web",
            "arguments": {
                "session_id": body_sid,
                "action": "web.crawl",
                "arguments": { "url": page_url, "max_depth": 1, "max_pages": 2 }
            }
        }),
    )
    .await;
    assert_eq!(crawl_res.status(), StatusCode::OK);
    let crawl_env = json_body(crawl_res).await;
    let crawl_payload: serde_json::Value =
        serde_json::from_str(crawl_env["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(crawl_payload["pages_fetched"], 1);
    assert_eq!(crawl_payload["stopped_reason"], "completed");

    // 6. memory_pressure surfaces HTTP 503 with Retry-After header.
    {
        let dev = mcp_studio_core::proxy::SsrfPolicy {
            allow_private_dev: true,
        };
        *mcp_studio_core::lock(&state.runtime.web_test_env_override) = Some((dev, Some(128)));
    }
    let mp_res = rpc(
        job_token.clone(),
        Some(job_sid_hdr.clone()),
        11,
        "tools/call",
        serde_json::json!({
            "name": "group.web",
            "arguments": {
                "session_id": body_sid,
                "action": "web.fetch",
                "arguments": { "url": page_url }
            }
        }),
    )
    .await;
    assert_eq!(mp_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let retry_after: u64 = mp_res
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .expect("Retry-After header must be present on 503 memory_pressure")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1, "Retry-After={retry_after}");
    let mp_json = json_body(mp_res).await;
    assert_eq!(mp_json["error"]["data"]["code"], "memory_pressure");
    assert!(mp_json["error"]["data"]["retry_after_ms"].is_u64());

    // 7. Zero files written to project_dir or raw-assets/.
    let files_after = collect_files(&proj_dir);
    assert_eq!(
        files_after, files_before,
        "web tools must never write files to project_dir"
    );

    shutdown.store(true, Ordering::Release);
    server_handle.join().expect("mock server thread finished");
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn t_perf_1_1_and_1_3_maintain_throttles_skips_inline_expire_and_workflow_filters_expired() {
    let (state, _tok) = bearer_state(&["tickets:read", "tools:read"]);
    state.runtime.start_queue();
    let ws_id = auth::default_workspace();
    let exp_sid = "11111111-2222-4333-8444-555555555555";
    let act_sid = "22222222-2222-4333-8444-555555555555";
    let now = now_ms();

    // Seed an active delegated session that we will expire without running janitor.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            ws_id,
            exp_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("exp-agent"),
            mcp::PROTOCOL_VERSION,
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            ws_id,
            exp_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            ws_id,
            exp_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
        conn.conn()
            .execute(
                "UPDATE mcp_sessions SET expires_at = ?1 WHERE workspace_id = ?2 AND session_key = ?3",
                params![now - 1_000, ws_id, exp_sid],
            )
            .unwrap();
    }

    // 1. maintain_body_uuid_session flushes the new active session, does NOT expire `exp_sid`.
    maintain_body_uuid_session(&state, ws_id, act_sid, "act-agent", now, true);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::mcp_sessions::get_session(conn.conn(), ws_id, exp_sid)
                .unwrap()
                .is_some(),
            "expire_idle_sessions must run in janitor, not inline in maintain_body_uuid_session"
        );
        let act = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), ws_id, act_sid)
            .unwrap()
            .unwrap();
        assert_eq!(act.last_seen, now);
    }

    // 2. Repeated non-forced refresh within 30s is throttled; at +30s it flushes to SQLite.
    maintain_body_uuid_session(&state, ws_id, act_sid, "act-agent", now + 10_000, false);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let act = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), ws_id, act_sid)
            .unwrap()
            .unwrap();
        assert_eq!(act.last_seen, now);
    }
    maintain_body_uuid_session(
        &state,
        ws_id,
        act_sid,
        "act-agent",
        now + crate::tools::sessions::SESSION_TOUCH_THROTTLE_MS,
        false,
    );
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let act = mcp_studio_storage::mcp_sessions::get_session(conn.conn(), ws_id, act_sid)
            .unwrap()
            .unwrap();
        assert_eq!(
            act.last_seen,
            now + crate::tools::sessions::SESSION_TOUCH_THROTTLE_MS
        );
    }

    // 3. Even before janitor runs, workflow.status fails closed on the expired session.
    let wf = state
        .runtime
        .call_in_workspace_with_session(
            ws_id,
            "exp-agent",
            Some(exp_sid),
            &serde_json::json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf["session_role"]["role"], "worker");
    assert_eq!(wf["session_role"]["can_manage_tickets"], false);
    assert_eq!(wf["session_role"]["can_write_knowledge"], false);

    // 4. Janitor tick evicts the expired session cleanly.
    let (released, _deleted) = state.runtime.run_janitor_tick(now + 1_000).unwrap();
    let _ = released;
    let conn = mcp_studio_core::lock(&state.runtime.db);
    assert!(
        mcp_studio_storage::mcp_sessions::get_session(conn.conn(), ws_id, exp_sid)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn t_perf_2_1_single_pass_large_scan_and_async_sse_trace() {
    // 1. Single-pass <= 128 KiB extracts rpc_method before redacting sensitive keys.
    let small_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "buffer.replace",
            "arguments": {
                "api_key": "secret-small-key",
                "access_token": "secret-small-tok",
                "path": "src/lib.rs"
            }
        }
    })
    .to_string();
    let (rpc, preview, cut) =
        trace::format_request_body_and_rpc("/mcp", small_body.as_bytes(), Some("application/json"));
    assert_eq!(rpc.as_deref(), Some("tools/call:buffer.replace"));
    assert!(!cut);
    assert!(!preview.contains("secret-small-key"));
    assert!(!preview.contains("secret-small-tok"));
    assert!(preview.contains("[REDACTED]"));

    // Non-/mcp path still redacts and pretty-prints without extracting rpc_method.
    let (non_mcp_rpc, non_mcp_preview, _) = trace::format_request_body_and_rpc(
        "/oauth/token",
        small_body.as_bytes(),
        Some("application/json"),
    );
    assert!(non_mcp_rpc.is_none());
    assert!(!non_mcp_preview.contains("secret-small-key"));

    // Exact 128 KiB boundary remains on the single-pass DOM path.
    let prefix = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"boundary.tool","arguments":{"pad":""#;
    let suffix = r#""}}}"#;
    let exact_len = 128 * 1024;
    let pad = "a".repeat(exact_len - prefix.len() - suffix.len());
    let exact_body = format!("{prefix}{pad}{suffix}");
    assert_eq!(exact_body.len(), exact_len);
    let (exact_rpc, _, exact_cut) =
        trace::format_request_body_and_rpc("/mcp", exact_body.as_bytes(), Some("application/json"));
    assert_eq!(exact_rpc.as_deref(), Some("tools/call:boundary.tool"));
    assert!(exact_cut);

    // 2. > 128 KiB truncated payload extracts rpc_method via DOM-free scan and redacts secrets.
    let big_pad = "x".repeat(140 * 1024);
    let big_body = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"file.write","arguments":{{"api_key":"secret-big-key","content":"{big_pad}"}}}}}}"#
    );
    let truncated_slice = &big_body.as_bytes()[..128 * 1024 + 1];
    let (big_rpc, big_preview, big_cut) =
        trace::format_request_body_and_rpc("/mcp", truncated_slice, Some("application/json"));
    assert_eq!(big_rpc.as_deref(), Some("tools/call:file.write"));
    assert!(big_cut);
    assert!(!big_preview.contains("secret-big-key"));
    assert!(big_preview.contains("[REDACTED]"));

    // 3. Edge cases for DOM-free extract_rpc_method_scan.
    assert_eq!(
        trace::extract_rpc_method_scan(
            br#"{"params":{"arguments":{"name":"wrong.tool","method":"fake"},"name":"real.tool"},"method":"tools/call"}"#
        )
        .as_deref(),
        Some("tools/call:real.tool")
    );
    assert_eq!(
        trace::extract_rpc_method_scan(
            br#"{"method":"tools\/call","params":{"name":"pkg\/tool\"1","arguments":{"blob":"cut"#
        )
        .as_deref(),
        Some("tools/call:pkg/tool\"1")
    );
    assert_eq!(trace::extract_rpc_method_scan(br#"{"method":123}"#), None);
    assert_eq!(
        trace::extract_rpc_method_scan(br#"{"method":"tools/ca"#),
        None
    );
    assert_eq!(
        trace::extract_rpc_method_scan(br#"{"method":"tools/call","params":{"arguments":{}"#),
        Some("tools/call".to_string())
    );

    // 4. Live SSE subscriber path offloads build+broadcast asynchronously and delivers redacted event.
    let (state, token) = bearer_state(&["tools:read"]);
    let ws_id = auth::default_workspace().to_string();
    let app = mcp_app_for_workspace(ws_id.clone(), state.clone());
    let mut sse_rx = state.control.subscribe_events();

    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(initialize_body())
        .unwrap();
    let res = app.oneshot(init_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    state.control.request_traces.flush();
    assert_eq!(state.control.request_traces.dropped_traces(), 0);

    let ev_payload = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let (ev_name, payload) = sse_rx.recv().await.unwrap();
            if ev_name == "workspace.trace" {
                break payload;
            }
        }
    })
    .await
    .expect("expected workspace.trace SSE event");
    assert!(!ev_payload.contains(&token));
    assert!(ev_payload.contains("Bearer [REDACTED]"));
    let ev_json: serde_json::Value = serde_json::from_str(&ev_payload).unwrap();
    assert_eq!(ev_json["workspace_id"], ws_id);
    assert_eq!(ev_json["trace"]["rpc_method"], "initialize");

    let recent = state.control.request_traces.recent(&ws_id);
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].rpc_method.as_deref(), Some("initialize"));
}

#[tokio::test]
async fn t_perf_2_2_http_sync_invalidation_and_uncached_token_revoke() {
    use mcp_studio_storage::accounts;

    let (state, token) = bearer_state(&["tools:read"]);
    const CP_HOST: &str = "127.0.0.1:8787";
    let ws_id = auth::default_workspace();
    let mcp_app = mcp_router(state.max_body).with_state(state.clone());
    let cp_app = crate::control::router(state.clone());

    let (op_cookie, op_csrf) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let h = accounts::hash_password("strong-pass-2026").unwrap();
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
        (format!("{}={t}", crate::control::SESSION_COOKIE), c)
    };

    let cp_req = |method: Method, uri: String, body: serde_json::Value| {
        let app = cp_app.clone();
        let cookie = op_cookie.clone();
        let csrf = op_csrf.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", CP_HOST)
                    .header(axum::http::header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    // 1. Warm cache with initialize + tools/list (grouped mode).
    let init_res = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(init_res.status(), StatusCode::OK);
    let hdr_sid = init_res
        .headers()
        .get(mcp::SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let list_grouped = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_grouped.status(), StatusCode::OK);
    let grouped_len = json_body(list_grouped).await["result"]["tools"]
        .as_array()
        .unwrap()
        .len();
    assert!(grouped_len < crate::tools::TOOLS.len());

    // 2. ws_cors_put synchronously invalidates CORS cache.
    let cors_allow = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/cors"),
        serde_json::json!({
            "mode": "custom",
            "allowed_origins": ["https://allowed.example.com"]
        }),
    )
    .await;
    assert_eq!(cors_allow.status(), StatusCode::OK);
    let opt_ok = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://allowed.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        opt_ok
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://allowed.example.com")
    );

    let cors_block = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/cors"),
        serde_json::json!({
            "mode": "custom",
            "allowed_origins": ["https://other.example.com"]
        }),
    )
    .await;
    assert_eq!(cors_block.status(), StatusCode::OK);
    let opt_denied = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/mcp")
                .header("host", HOST)
                .header("origin", "https://allowed.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_denied.status(), StatusCode::FORBIDDEN);

    // 3. ws_headers_put synchronously invalidates require/response header cache.
    let hdr_put = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/headers"),
        serde_json::json!({
            "response_headers": { "X-Custom-Resp": "v1" },
            "require_headers": ["X-Custom-Req"]
        }),
    )
    .await;
    assert_eq!(hdr_put.status(), StatusCode::OK);
    let missing_hdr = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(missing_hdr.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        missing_hdr
            .headers()
            .get("x-custom-resp")
            .and_then(|v| v.to_str().ok()),
        Some("v1")
    );
    let with_hdr = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header("x-custom-req", "present")
                .body(initialize_body())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_hdr.status(), StatusCode::OK);
    assert_eq!(
        with_hdr
            .headers()
            .get("x-custom-resp")
            .and_then(|v| v.to_str().ok()),
        Some("v1")
    );
    // Clear required headers for subsequent checks.
    assert_eq!(
        cp_req(
            Method::PUT,
            format!("/api/v1/workspaces/{ws_id}/headers"),
            serde_json::json!({
                "response_headers": {},
                "require_headers": []
            }),
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 4. ws_quotas_put synchronously invalidates cached_quotas.
    let q_put = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/quotas"),
        serde_json::json!({ "max_tool_calls_per_minute": 7 }),
    )
    .await;
    assert_eq!(q_put.status(), StatusCode::OK);
    assert_eq!(
        state
            .runtime
            .cached_quotas(ws_id)
            .unwrap()
            .max_tool_calls_per_minute,
        7
    );

    // 5. workspaces_patch synchronously invalidates tool_list_mode cache.
    let patch_res = cp_req(
        Method::PATCH,
        format!("/api/v1/workspaces/{ws_id}"),
        serde_json::json!({ "tool_list_mode": "flat" }),
    )
    .await;
    assert_eq!(patch_res.status(), StatusCode::OK);
    let list_flat = mcp_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .header(mcp::SESSION_HEADER, &hdr_sid)
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_flat.status(), StatusCode::OK);
    let flat_len = json_body(list_flat).await["result"]["tools"]
        .as_array()
        .unwrap()
        .len();
    let expected_flat =
        crate::tools::tools_list_json_filtered(&state.runtime, ws_id, &["tools:read".to_string()])
            ["tools"]
            .as_array()
            .unwrap()
            .len();
    assert_eq!(flat_len, expected_flat);
    assert!(flat_len > grouped_len);

    // 6. ws_auth_put synchronously invalidates auth_methods & challenge cache.
    let auth_oauth = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/auth"),
        serde_json::json!({
            "auth_methods": [
                { "method": "oauth", "applies_to": "all", "enabled": true }
            ]
        }),
    )
    .await;
    assert_eq!(auth_oauth.status(), StatusCode::OK);
    let oauth_401 = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", None, None))
        .await
        .unwrap();
    assert_eq!(oauth_401.status(), StatusCode::UNAUTHORIZED);
    assert!(
        oauth_401
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("resource_metadata=")
    );

    let auth_bearer = cp_req(
        Method::PUT,
        format!("/api/v1/workspaces/{ws_id}/auth"),
        serde_json::json!({
            "auth_methods": [
                { "method": "bearer", "applies_to": "all", "enabled": true }
            ]
        }),
    )
    .await;
    assert_eq!(auth_bearer.status(), StatusCode::OK);
    let bearer_401 = mcp_app
        .clone()
        .oneshot(request(Method::POST, "/mcp", None, None))
        .await
        .unwrap();
    assert_eq!(bearer_401.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        bearer_401
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"mcp-studio\"")
    );

    // 7. Token revoke is immediately enforced while workspace_meta_cache remains warm (uncached verify_token).
    let tok_create = cp_req(
        Method::POST,
        format!("/api/v1/workspaces/{ws_id}/tokens"),
        serde_json::json!({ "name": "temp", "scopes": ["tools:read"] }),
    )
    .await;
    assert_eq!(tok_create.status(), StatusCode::CREATED);
    let tok_json = json_body(tok_create).await;
    let tok_id = tok_json["data"]["id"].as_str().unwrap().to_string();
    let tok_plain = tok_json["data"]["token"].as_str().unwrap().to_string();

    assert_eq!(
        mcp_app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&tok_plain), None))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let epoch_before_revoke = mcp_studio_core::lock(&state.runtime.workspace_meta_cache).epoch();
    let revoke_res = cp_req(
        Method::DELETE,
        format!("/api/v1/tokens/{tok_id}"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(revoke_res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        mcp_studio_core::lock(&state.runtime.workspace_meta_cache).epoch(),
        epoch_before_revoke
    );
    assert_eq!(
        mcp_app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&tok_plain), None))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 8. workspaces_delete synchronously evicts workspace metadata from cache.
    let slug = state
        .runtime
        .cached_workspace(ws_id)
        .unwrap()
        .unwrap()
        .slug
        .clone();
    let del_res = cp_req(
        Method::DELETE,
        format!("/api/v1/workspaces/{ws_id}"),
        serde_json::json!({ "confirm_slug": slug }),
    )
    .await;
    assert_eq!(del_res.status(), StatusCode::OK);
    assert!(state.runtime.cached_workspace(ws_id).unwrap().is_none());
    let post_del = mcp_app
        .oneshot(request(Method::POST, "/mcp", Some(&token), None))
        .await
        .unwrap();
    assert_eq!(post_del.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
