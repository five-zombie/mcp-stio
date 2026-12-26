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
        "mcp-studio-f4b-{}-{n}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config::default();
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

    // Create account + session directly via storage
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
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
        (t, c)
    };
    (dir, state, format!("mcp_studio_session={tok}"), csrf)
}

async fn read_json(res: Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn f4b_crud_lifecycle_port_fallback_identity_clone_and_delete() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj = dir.join("proj");
    let app = control::router(state.clone());

    // Bind a temporary port to simulate a preferred port clash
    let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_port = blocker.local_addr().unwrap().port();

    // 1. Create workspace with preferred_port = busy_port + custom MCP identity
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({
                        "slug": "kobar-game",
                        "title": "Kobar Game",
                        "project_dir": proj.to_string_lossy(),
                        "host": "127.0.0.1",
                        "preferred_port": busy_port,
                        "mcp_name": "kobar-mcp",
                        "mcp_version": "2.3.4",
                        "mcp_instructions": "Use the mid-poly asset.",
                        "auth_mode": "none",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = read_json(res).await;
    let ws_id = created["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["data"]["status"], "stopped");
    assert_eq!(created["data"]["preferred_port"], busy_port);

    // 2. Port check reports busy_port unavailable
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/port/check"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(read_json(res).await["data"]["available"], false);

    // 3. Start workspace → falls back to a free port + operation_id recorded
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/actions/start"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(r#"{"port_fallback":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let start_json = read_json(res).await;
    assert_eq!(start_json["data"]["state"], "succeeded");
    assert_eq!(start_json["data"]["fallback_used"], true);
    let actual_port = start_json["data"]["actual_port"].as_u64().unwrap() as u16;
    assert_ne!(actual_port, busy_port);
    let op_id = start_json["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // The operation can be read via GET /api/v1/operations/{id}
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/operations/{op_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(read_json(res).await["data"]["state"], "succeeded");

    // 4. Send MCP `initialize` straight to the actual listener → verify mcp_name/version/instructions (T-4.5)
    let init_resp: Value = tokio::task::spawn_blocking(move || {
        let host = "127.0.0.1";
        let url = format!("http://{host}:{actual_port}/mcp");
        let r = ureq::post(&url)
            .set("content-type", "application/json")
            .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .unwrap();
        serde_json::from_str(&r.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "kobar-mcp");
    assert_eq!(init_resp["result"]["serverInfo"]["version"], "2.3.4");
    let instr = init_resp["result"]["instructions"].as_str().unwrap();
    assert!(instr.starts_with("Use the mid-poly asset."));
    assert!(instr.contains("session_id"));
    if crate::knowledges::is_knl_view_installed() {
        assert!(instr.contains("knl-view"));
    }

    // 5. Add a bearer token to the source workspace then CLONE → the clone does NOT carry the token (T-4.14)
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::auth::create_token(
            db.conn(),
            &ws_id,
            &["tools:read".into()],
            None,
            now_ms(),
            &state.runtime.token_pepper,
        )
        .unwrap();
    }
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/clone"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let cloned = read_json(res).await;
    let clone_id = cloned["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(cloned["data"]["slug"], "kobar-game-copy");
    assert_eq!(cloned["data"]["status"], "stopped");
    assert!(cloned["data"]["preferred_port"].is_null());
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        assert!(
            mcp_studio_storage::auth::list_tokens(db.conn(), &clone_id)
                .unwrap()
                .is_empty()
        );
    }

    // 5b. Restart with keep_port=true keeps actual_port; force_new_port=true changes the port
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/actions/restart"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    r#"{"port_fallback":true,"keep_port":true,"force_new_port":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let keep_json = read_json(res).await;
    assert_eq!(keep_json["data"]["state"], "succeeded");
    assert_eq!(keep_json["data"]["previous_port"], actual_port);
    assert_eq!(keep_json["data"]["actual_port"], actual_port);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/actions/restart"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    r#"{"port_fallback":true,"keep_port":false,"force_new_port":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let new_json = read_json(res).await;
    assert_eq!(new_json["data"]["state"], "succeeded");
    assert_eq!(new_json["data"]["previous_port"], actual_port);
    let reset_port = new_json["data"]["actual_port"].as_u64().unwrap() as u16;
    assert_ne!(reset_port, actual_port);
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let persisted = workspaces::get(db.conn(), &ws_id).unwrap().unwrap();
        assert_eq!(persisted.preferred_port, Some(i64::from(reset_port)));
    }

    // 6. Stop workspace asal
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/actions/stop"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // 7. Delete with wrong confirm_slug → 422; correct confirm_slug → remove DB, project directory remains
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(r#"{"confirm_slug":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let res = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(r#"{"confirm_slug":"kobar-game"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(proj.is_dir()); // the project directory is NEVER deleted

    drop(blocker);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f7_multi_port_isolated_identity_health_independent_failure_and_separate_domain_cors() {
    let (dir, state, cookie, csrf) = setup_state();
    state.runtime.start_queue();
    let app = control::router(state.clone());

    let proj_a = dir.join("proj-alpha");
    let proj_b = dir.join("proj-beta");
    let proj_missing = dir.join("proj-does-not-exist");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();
    std::fs::create_dir_all(&proj_missing).unwrap();

    // 1. Create two healthy workspaces (A & B) and one broken workspace (C, dir missing)
    let mk_ws = |slug: &str, title: &str, pdir: &std::path::Path| {
        json!({
            "slug": slug,
            "title": title,
            "project_dir": pdir.to_string_lossy(),
            "host": "127.0.0.1",
            "auth_mode": "bearer",
            "mcp_name": title,
            "mcp_version": "1.0.0",
        })
    };

    let mut ids = Vec::new();
    for (slug, title, pdir) in [
        ("alpha-ws", "Project Alpha", proj_a.as_path()),
        ("beta-ws", "Project Beta", proj_b.as_path()),
        ("broken-ws", "Project Broken", proj_missing.as_path()),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(mk_ws(slug, title, pdir).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let j = read_json(res).await;
        ids.push(j["data"]["id"].as_str().unwrap().to_string());
    }
    let (id_a, id_b, id_c) = (&ids[0], &ids[1], &ids[2]);

    // 2. Start A and B on two separate ports at the same time
    let start_a = state
        .control
        .supervisor
        .start(&state, id_a, true, now_ms())
        .await
        .unwrap();
    let start_b = state
        .control
        .supervisor
        .start(&state, id_b, true, now_ms())
        .await
        .unwrap();
    assert_ne!(start_a.actual_port, start_b.actual_port);

    // 3. Delete dir C then start → failure isolated without taking down A or B
    std::fs::remove_dir_all(&proj_missing).unwrap();
    let err_c = state
        .control
        .supervisor
        .start(&state, id_c, true, now_ms())
        .await;
    assert!(err_c.is_err());
    assert!(state.control.supervisor.is_running(id_a));
    assert!(state.control.supervisor.is_running(id_b));

    // 4. Verify GET / and GET /health on both ports return their own title & project_dir
    let port_a = start_a.actual_port;
    let port_b = start_b.actual_port;
    let (root_a, health_b) = tokio::task::spawn_blocking(move || {
        let ra_s = ureq::get(&format!("http://127.0.0.1:{port_a}/"))
            .call()
            .unwrap()
            .into_string()
            .unwrap();
        let ra: Value = serde_json::from_str(&ra_s).unwrap();
        let hb_s = ureq::get(&format!("http://127.0.0.1:{port_b}/health"))
            .call()
            .unwrap()
            .into_string()
            .unwrap();
        let hb: Value = serde_json::from_str(&hb_s).unwrap();
        (ra, hb)
    })
    .await
    .unwrap();
    let canon_a = std::fs::canonicalize(&proj_a).unwrap();
    let canon_b = std::fs::canonicalize(&proj_b).unwrap();
    assert_eq!(root_a["title"], "Project Alpha");
    assert_eq!(root_a["slug"], "alpha-ws");
    assert_eq!(root_a["project_dir"], canon_a.to_string_lossy().as_ref());
    assert_eq!(health_b["title"], "Project Beta");
    assert_eq!(health_b["slug"], "beta-ws");
    assert_eq!(health_b["project_dir"], canon_b.to_string_lossy().as_ref());

    // 5. Token & ticket isolation between the two ports
    let (tok_a, tok_b) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let scopes = vec![
            "tools:read".to_string(),
            "virtual:write".to_string(),
            "tickets:read".to_string(),
            "tickets:write".to_string(),
        ];
        let ta = mcp_studio_storage::auth::create_token(
            db.conn(),
            id_a,
            &scopes,
            None,
            now_ms(),
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext;
        let tb = mcp_studio_storage::auth::create_token(
            db.conn(),
            id_b,
            &scopes,
            None,
            now_ms(),
            &state.runtime.token_pepper,
        )
        .unwrap()
        .plaintext;
        (ta, tb)
    };

    let planner_sid_a = "aaaaaaaa-1111-4222-8333-444444444444".to_string();
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            id_a,
            &planner_sid_a,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("planner-a"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            db.conn(),
            id_a,
            &planner_sid_a,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }
    let ta_clone = tok_a.clone();
    let tb_clone = tok_b.clone();
    let (cross_status, b_ticket_count) = tokio::task::spawn_blocking(move || {
            let init_body =
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
            // Token A creates a ticket on port A
            let init_a = ureq::post(&format!("http://127.0.0.1:{port_a}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .send_string(&init_body)
                .unwrap();
            let sid_a = init_a.header("mcp-session-id").unwrap().to_string();
            let _ = ureq::post(&format!("http://127.0.0.1:{port_a}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .set("Mcp-Session-Id", &sid_a)
                .send_string(
                    &json!({
                        "jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"ticket.create","arguments":{"session_id":planner_sid_a,"title":"Special Alpha"}}
                    })
                    .to_string(),
                )
                .unwrap();

            // Token A rejected (401) on port B
            let cross = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .send_string(&init_body);
            let cross_code = match cross {
                Err(ureq::Error::Status(code, _)) => code,
                _ => 200,
            };

            // Token B on port B does not see A's tickets
            let init_b = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {tb_clone}"))
                .send_string(&init_body)
                .unwrap();
            let sid_b = init_b.header("mcp-session-id").unwrap().to_string();
            let list_b_s = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {tb_clone}"))
                .set("Mcp-Session-Id", &sid_b)
                .send_string(
                    &json!({
                        "jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"ticket.list","arguments":{"session_id":null}}
                    })
                    .to_string(),
                )
                .unwrap()
                .into_string()
                .unwrap();
            let list_b: Value = serde_json::from_str(&list_b_s).unwrap();
            let text_b = list_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}");
            let inner_b: Value = serde_json::from_str(text_b).unwrap_or(Value::Null);
            let count = inner_b.as_array().map(|a| a.len()).unwrap_or(99);
            (cross_code, count)
        })
        .await
        .unwrap();
    assert_eq!(cross_status, 401);
    assert_eq!(b_ticket_count, 0);

    // 6. T-7.5: Independent domain & CORS per workspace
    for (ws_id, host, url) in [
        (
            id_a.as_str(),
            "alpha.example.com",
            "https://alpha.example.com",
        ),
        (
            id_b.as_str(),
            "beta.example.com",
            "https://beta.example.com",
        ),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "provider": "external",
                            "hostname": host,
                            "public_url": url
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    let (a_ok, a_on_b, b_ok) = tokio::task::spawn_blocking(move || {
        let r1 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_a}/mcp"))
            .set("Origin", "https://alpha.example.com")
            .set("Access-Control-Request-Method", "POST")
            .call()
            .unwrap();
        let a_allow = r1
            .header("access-control-allow-origin")
            .unwrap_or("")
            .to_string();

        let r2 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_b}/mcp"))
            .set("Origin", "https://alpha.example.com")
            .set("Access-Control-Request-Method", "POST")
            .call();
        let a_on_b_code = match r2 {
            Err(ureq::Error::Status(code, _)) => code,
            _ => 200,
        };

        let r3 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_b}/mcp"))
            .set("Origin", "https://beta.example.com")
            .set("Access-Control-Request-Method", "POST")
            .call()
            .unwrap();
        let b_allow = r3
            .header("access-control-allow-origin")
            .unwrap_or("")
            .to_string();
        (a_allow, a_on_b_code, b_allow)
    })
    .await
    .unwrap();
    assert_eq!(a_ok, "https://alpha.example.com");
    assert_eq!(a_on_b, 403);
    assert_eq!(b_ok, "https://beta.example.com");

    // 7. shared_project_dir warning on GET /api/v1/listeners
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    mk_ws("alpha-dup", "Alpha Shared", proj_a.as_path()).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/listeners")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let lj = read_json(res).await;
    assert_eq!(lj["data"]["active_count"], 2);
    let alpha_entry = lj["data"]["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["slug"] == "alpha-ws")
        .unwrap();
    assert_eq!(alpha_entry["shared_project_dir_warning"], true);
    let beta_entry = lj["data"]["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["slug"] == "beta-ws")
        .unwrap();
    assert_eq!(beta_entry["shared_project_dir_warning"], false);

    // 8. Port is permanently locked after the first start (persists across force-close/boot),
    //    and only changes on Reset Port (force_new_port = true).
    let persisted_a = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        workspaces::get(db.conn(), id_a)
            .unwrap()
            .unwrap()
            .preferred_port
    };
    assert_eq!(persisted_a, Some(i64::from(port_a)));

    state.control.supervisor.stop(&state, id_a, now_ms()).await;
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        workspaces::reconcile_runtime_on_boot(db.conn(), now_ms()).unwrap();
    }
    let restart_after_boot = state
        .control
        .supervisor
        .start(&state, id_a, true, now_ms())
        .await
        .unwrap();
    assert_eq!(restart_after_boot.actual_port, port_a);

    state.control.supervisor.stop(&state, id_a, now_ms()).await;
    state.control.supervisor.stop(&state, id_b, now_ms()).await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn fs_browse_and_patch_project_dir_works_and_enforces_trusted_dir() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj_v1 = dir.join("proj");
    let proj_v2 = dir.join("proj-v2");
    let outside = std::env::temp_dir();
    std::fs::create_dir_all(&proj_v2).unwrap();
    std::fs::write(dir.join("not-dir.txt"), "hi").unwrap();
    let app = control::router(state.clone());

    // 1. GET /api/v1/fs/browse?path=<dir> returns only subfolders
    let uri = format!(
        "/api/v1/fs/browse?path={}",
        dir.to_string_lossy().replace(' ', "%20")
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bj = read_json(res).await;
    let names: Vec<&str> = bj["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert!(names.contains(&"proj"));
    assert!(names.contains(&"proj-v2"));
    assert!(!names.contains(&"not-dir.txt"));
    assert_eq!(bj["data"]["restricted"], false);

    // 2. Create workspace with proj_v1 then PATCH project_dir -> proj_v2
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "slug": "patch-dir-ws",
                        "title": "Patch Dir",
                        "project_dir": proj_v1.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let cj = read_json(res).await;
    let ws_id = cj["data"]["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "project_dir": proj_v2.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let pj = read_json(res).await;
    let canon_v2 = std::fs::canonicalize(&proj_v2).unwrap();
    assert_eq!(
        pj["data"]["project_dir"],
        canon_v2.to_string_lossy().as_ref()
    );

    // Missing path rejected 422
    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "project_dir": dir.join("does-not-exist").to_string_lossy() })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2b. POST /api/v1/workspaces with only `title` (no slug) auto-generates a unique slug
    let r_auto1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "title": "My Quick App" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_auto1.status(), StatusCode::CREATED);
    let j_auto1 = read_json(r_auto1).await;
    assert_eq!(j_auto1["data"]["slug"], "my-quick-app");

    let r_auto2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "title": "My Quick App" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_auto2.status(), StatusCode::CREATED);
    let j_auto2 = read_json(r_auto2).await;
    assert_ne!(j_auto1["data"]["id"], j_auto2["data"]["id"]);
    assert_ne!(j_auto1["data"]["slug"], j_auto2["data"]["slug"]);

    // 2c. POST /api/v1/workspaces rejects forbidden names and titles shorter than 5 chars
    for banned in [
        "mcp",
        "mpc",
        "pcm",
        "mpc-studio",
        "mcp-studio",
        "mcp studio",
        "studio mcp",
        "stio mcp",
        "mcp stio",
    ] {
        let r_ban = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "title": banned }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_ban.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "banned={banned}"
        );
        let j_ban = read_json(r_ban).await;
        assert_eq!(j_ban["error"]["code"], "reserved_name", "banned={banned}");
    }
    let r_short = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "title": "app1" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_short.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(read_json(r_short).await["error"]["code"], "invalid_config");

    // 3. browse_dirs in restricted mode rejects paths outside the trusted root
    let trusted = vec![dir.clone()];
    let ok_root = browse_dirs(&trusted, "").ok().unwrap();
    assert_eq!(ok_root["restricted"], true);
    let err_out = browse_dirs(&trusted, &outside.to_string_lossy());
    assert!(err_out.is_err());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f19_stack_detect_templates_and_portable_bundle_roundtrip() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj = dir.join("sample-rust-app");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"sample\"\n").unwrap();
    let app = control::router(state.clone());

    // 1. POST /api/v1/fs/detect-stack identifies Rust/Cargo and recommends rust-service
    let det = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/detect-stack")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": proj.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(det.status(), StatusCode::OK);
    let det_j = read_json(det).await;
    assert_eq!(det_j["data"]["stack"]["primary_language"], "rust");
    assert_eq!(det_j["data"]["stack"]["package_manager"], "cargo");
    assert_eq!(
        det_j["data"]["stack"]["recommended_template"],
        "rust-service"
    );

    // 2. GET /api/v1/workspace-templates returns all 5 preset templates
    let tpls = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/workspace-templates")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tpls.status(), StatusCode::OK);
    let tpls_j = read_json(tpls).await;
    assert_eq!(tpls_j["data"].as_array().unwrap().len(), 5);

    // 3. Create workspace from `rust-service` template (auto-applies ignored_paths + quotas)
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "slug": "rust-tpl-ws",
                        "title": "Rust Template WS",
                        "project_dir": proj.to_string_lossy(),
                        "template": "rust-service"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let created_j = read_json(create).await;
    let ws_id = created_j["data"]["id"].as_str().unwrap().to_string();
    let ignores = created_j["data"]["ignored_paths"].as_array().unwrap();
    assert!(ignores.iter().any(|v| v == "target"));

    // Seed a secret on source workspace to prove portable bundle never leaks it
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::secrets::put_secret(
            conn.conn(),
            &state.runtime.master_key.key,
            1,
            mcp_studio_storage::secrets::SecretOwnerType::Tunnel,
            &ws_id,
            "token",
            b"super-secret-must-not-export",
            now_ms(),
        )
        .unwrap();
    }

    // 4. Export portable bundle -> contains quotas/ignores, zero secret leakage
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/portable-bundle"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let exp_j = read_json(exp).await;
    assert!(!exp_j.to_string().contains("super-secret-must-not-export"));
    assert_eq!(exp_j["data"]["quotas"]["max_tool_calls_per_minute"], 120);
    let bundle_val = exp_j["data"].clone();

    // 5. Importing a bundle with a smuggled secret field is rejected 422 secret_field_forbidden
    let mut bad_bundle = bundle_val.clone();
    bad_bundle["token"] = json!("leaked-tok");
    let bad_imp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces/import-bundle")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "bundle": bad_bundle,
                        "slug": "bad-import",
                        "title": "Bad Import"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_imp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(bad_imp).await["error"]["code"],
        "secret_field_forbidden"
    );

    // 6. Valid portable bundle import creates a new workspace with matching policies & quotas
    let imp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces/import-bundle")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "bundle": bundle_val,
                        "slug": "rust-imported",
                        "title": "Rust Imported WS",
                        "project_dir": proj.to_string_lossy()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(imp.status(), StatusCode::CREATED);
    let imp_j = read_json(imp).await;
    let imported_id = imp_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(imp_j["data"]["slug"], "rust-imported");
    let imported_q = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::get_quotas(conn.conn(), &imported_id).unwrap()
    };
    assert_eq!(imported_q.max_tool_calls_per_minute, 120);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f19_config_as_code_diff_export_apply_and_security_guards() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f19-sync-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let trusted_root = dir.join("trusted");
    let proj = trusted_root.join("svc-config-sync");
    let untrusted_proj = dir.join("outside-untrusted");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&untrusted_proj).unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        b"test-pepper-f19".to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![trusted_root.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![trusted_root.clone()],
        ..Default::default()
    };
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let restricted_state =
        http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
        let db = mcp_studio_core::lock(&restricted_state.runtime.db);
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
        (t, c)
    };
    let cookie = format!("mcp_studio_session={tok}");
    let app = control::router(restricted_state.clone());

    // 1. Create workspace inside trusted_root
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "slug": "cfg-sync-ws",
                        "title": "Config Sync Alpha",
                        "description": "Initial description",
                        "project_dir": proj.to_string_lossy(),
                        "mcp_name": "cfg-sync-mcp",
                        "mcp_version": "1.0.0",
                        "symbol_source": "auto"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let ws_id = read_json(create).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Diff before file exists -> file_exists = false, in_sync = false
    let diff0 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff0.status(), StatusCode::OK);
    let diff0_j = read_json(diff0).await;
    assert_eq!(diff0_j["data"]["file_exists"], false);
    assert_eq!(diff0_j["data"]["in_sync"], false);

    // 3. Export -> writes <project_dir>/mcp-studio.workspace.json
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
    assert!(cfg_path.is_file());

    // 4. Diff immediately after export -> file_exists = true, in_sync = true, 0 changes
    let diff1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff1.status(), StatusCode::OK);
    let diff1_j = read_json(diff1).await;
    assert_eq!(diff1_j["data"]["file_exists"], true);
    assert_eq!(diff1_j["data"]["in_sync"], true);
    assert!(diff1_j["data"]["changes"].as_array().unwrap().is_empty());

    // 5. Mutate mcp-studio.workspace.json on disk -> diff detects exact fields
    let mut disk_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    disk_val["title"] = json!("Config Sync Beta");
    disk_val["description"] = json!("Updated via Git");
    disk_val["require_plan_approval"] = json!(true);
    disk_val["ignored_paths"] = json!(["target", "dist"]);
    disk_val["quotas"]["max_daily_tokens"] = json!(250_000);
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();

    let diff2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff2.status(), StatusCode::OK);
    let diff2_j = read_json(diff2).await;
    assert_eq!(diff2_j["data"]["in_sync"], false);
    let changed_fields: Vec<&str> = diff2_j["data"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["field"].as_str().unwrap())
        .collect();
    assert_eq!(
        changed_fields,
        vec![
            "title",
            "description",
            "require_plan_approval",
            "ignored_paths",
            "quotas"
        ]
    );

    // 6. Apply from disk -> updates DB and subsequent diff is in_sync = true
    let apply = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apply.status(), StatusCode::OK);
    let apply_j = read_json(apply).await;
    assert_eq!(apply_j["data"]["workspace"]["title"], "Config Sync Beta");
    assert_eq!(apply_j["data"]["workspace"]["require_plan_approval"], true);
    {
        let conn = mcp_studio_core::lock(&restricted_state.runtime.db);
        let q = workspaces::get_quotas(conn.conn(), &ws_id).unwrap();
        assert_eq!(q.max_daily_tokens, 250_000);
    }

    let diff3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff3.status(), StatusCode::OK);
    assert_eq!(read_json(diff3).await["data"]["in_sync"], true);

    // 7. Hard-reject forbidden secret keys in mcp-studio.workspace.json on both diff and apply
    let mut bad_secret = disk_val.clone();
    bad_secret["api_key"] = json!("sk-live-secret-123");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&bad_secret).unwrap(),
    )
    .unwrap();

    let bad_diff = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_diff.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(bad_diff).await["error"]["code"],
        "secret_field_forbidden"
    );

    let bad_apply = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_apply.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(bad_apply).await["error"]["code"],
        "secret_field_forbidden"
    );

    // 8. Symlink escape guard: replacing mcp-studio.workspace.json with a symlink is rejected
    #[cfg(unix)]
    {
        let outside_file = dir.join("outside-secret.json");
        std::fs::write(&outside_file, "{}").unwrap();
        std::fs::remove_file(&cfg_path).unwrap();
        std::os::unix::fs::symlink(&outside_file, &cfg_path).unwrap();
        let sym_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sym_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(read_json(sym_res).await["error"]["code"], "symlink_escape");
    }

    // 9. Path outside trusted_dir_projects is rejected with 422 untrusted_project_dir
    let untrusted_ws_id = {
        let conn = mcp_studio_core::lock(&restricted_state.runtime.db);
        let spec = NewWorkspace {
            slug: "untrusted-ws".into(),
            title: "Untrusted Path WS".into(),
            description: String::new(),
            project_dir: untrusted_proj.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "untrusted-mcp".into(),
            mcp_version: "1.0.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        };
        workspaces::create(conn.conn(), &spec, now_ms()).unwrap().id
    };
    let untrusted_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{untrusted_ws_id}/config-sync/export"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(untrusted_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(untrusted_res).await["error"]["code"],
        "untrusted_project_dir"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn fs_mkdir_creates_project_dir_in_trusted_root_and_enforces_security_guards() {
    // 1. Unrestricted instance (empty trusted_dir_projects) rejects mkdir with 403
    let (unrestricted_dir, unrestricted_state, u_cookie, u_csrf) = setup_state();
    let unrestricted_app = control::router(unrestricted_state);
    let no_trust_res = unrestricted_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &u_cookie)
                .header("x-csrf-token", &u_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "new-project" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_trust_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(no_trust_res).await["error"]["code"],
        "trusted_root_required"
    );
    std::fs::remove_dir_all(&unrestricted_dir).ok();

    // 2. Restricted instance with two trusted roots + one outside directory
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-fs-mkdir-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root_a = dir.join("projects-a");
    let root_b = dir.join("projects-b");
    let existing_sub = root_a.join("existing-sub");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&existing_sub).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        b"test-pepper-mkdir".to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x3Cu8; 32], 1),
        vec![root_a.clone(), root_b.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![root_a.clone(), root_b.clone()],
        ..Default::default()
    };
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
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
        (t, c)
    };
    let cookie = format!("mcp_studio_session={tok}");
    let app = control::router(state.clone());

    // 2a. Unauthenticated -> 401; missing CSRF -> 403
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "alpha" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "alpha" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(no_csrf).await["error"]["code"], "csrf_invalid");

    // 2b. Multiple trusted roots without explicit `root` -> 422 trusted_root_ambiguous
    let ambig = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "alpha" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ambig.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(ambig).await["error"]["code"],
        "trusted_root_ambiguous"
    );

    // 2c. Invalid folder names (traversal, separators, dot-prefix, spaces, reserved) -> 422
    for bad_name in [
        "",
        "   ",
        ".",
        "..",
        "../escape",
        "nested/child",
        "nested\\child",
        ".hidden",
        "-leading-dash",
        "trailing-dot.",
        "two..dots",
        "has space",
        "CON",
    ] {
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": bad_name,
                            "root": root_a.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bad.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_name={bad_name:?}"
        );
        assert_eq!(
            read_json(bad).await["error"]["code"],
            "invalid_folder_name",
            "bad_name={bad_name:?}"
        );
    }

    // 2d. Nested subdirectory inside trusted root rejected -> 422 not_trusted_root
    let nested_root = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "inside-sub",
                        "root": existing_sub.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nested_root.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(nested_root).await["error"]["code"],
        "not_trusted_root"
    );

    // 2e. Untrusted root outside trusted_dir_projects rejected -> 403 untrusted_project_dir
    let outside_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "escaped",
                        "root": outside.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(outside_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(outside_res).await["error"]["code"],
        "untrusted_project_dir"
    );
    assert!(!outside.join("escaped").exists());

    // 2f. Valid creation under root_a -> 201 Created, exists on disk, audit logged
    let created_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "my-new-service_v1",
                        "root": root_a.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_res.status(), StatusCode::CREATED);
    let created_json = read_json(created_res).await;
    let canon_root_a = std::fs::canonicalize(&root_a).unwrap();
    let expected_created = canon_root_a.join("my-new-service_v1");
    assert!(expected_created.is_dir());
    assert_eq!(created_json["data"]["name"], "my-new-service_v1");
    assert_eq!(
        created_json["data"]["path"],
        expected_created.to_string_lossy().as_ref()
    );
    assert_eq!(
        created_json["data"]["root"],
        canon_root_a.to_string_lossy().as_ref()
    );

    // Duplicate creation returns 409 folder_already_exists
    let dup_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/mkdir")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "my-new-service_v1",
                        "root": root_a.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_res.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(dup_res).await["error"]["code"],
        "folder_already_exists"
    );

    // Audit entry recorded for fs.project_dir.create
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let count: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'fs.project_dir.create'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    // Single-root helper defaults automatically when `root` is omitted
    let single_trusted = vec![root_b.clone()];
    let (name_b, path_b, _) =
        create_project_dir_in_trusted_root(&single_trusted, None, "auto-root-proj")
            .ok()
            .unwrap();
    assert_eq!(name_b, "auto-root-proj");
    assert!(std::path::Path::new(&path_b).is_dir());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f30_fs_bootstrap_initializes_git_and_knowledges_idempotently_and_enforces_guards() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-fs-bootstrap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let trusted_root = dir.join("trusted");
    let greenfield = trusted_root.join("fresh-service");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&greenfield).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        b"test-pepper-bootstrap".to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![trusted_root.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![trusted_root.clone()],
        ..Default::default()
    };
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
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
        (t, c)
    };
    let cookie = format!("mcp_studio_session={tok}");
    let app = control::router(state.clone());

    // 1. Unauthenticated -> 401; missing CSRF -> 403
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/bootstrap")
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": greenfield.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/bootstrap")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": greenfield.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 2. Outside trusted_dir_projects -> 422 untrusted_project_dir
    let untrusted_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/bootstrap")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": outside.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(untrusted_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(untrusted_res).await["error"]["code"],
        "untrusted_project_dir"
    );
    assert!(!outside.join(".git").exists());
    assert!(!outside.join(".knowledges").exists());

    // 3. First bootstrap on greenfield directory initializes .knowledges/{README.md,map.json} only (no .git)
    let first_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/bootstrap")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": greenfield.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_res.status(), StatusCode::OK);
    let first_j = read_json(first_res).await;
    assert!(first_j["data"].get("git_initialized").is_none());
    let created_files = first_j["data"]["created_files"].as_array().unwrap();
    assert_eq!(created_files.len(), 2);
    assert!(!greenfield.join(".git").exists());
    assert!(greenfield.join(".knowledges/README.md").is_file());
    assert!(greenfield.join(".knowledges/map.json").is_file());

    // 4. Customize README.md and re-run bootstrap -> strictly idempotent (never overwrites existing files)
    let custom_readme = "# Custom Existing README
";
    std::fs::write(greenfield.join(".knowledges/README.md"), custom_readme).unwrap();
    let second_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/fs/bootstrap")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "path": greenfield.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second_res.status(), StatusCode::OK);
    let second_j = read_json(second_res).await;
    assert!(second_j["data"].get("git_initialized").is_none());
    assert!(!greenfield.join(".git").exists());
    assert!(
        second_j["data"]["created_files"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        second_j["data"]["existing_files"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        std::fs::read_to_string(greenfield.join(".knowledges/README.md")).unwrap(),
        custom_readme
    );

    // Audit entries recorded for fs.project_dir.bootstrap
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let count: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'fs.project_dir.bootstrap'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g4a_workspace_tool_list_mode_api_and_config_sync() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g4a-tlm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        b"test-pepper-g4a".to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Bu8; 32], 1),
        vec![dir.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![dir.clone()],
        ..Default::default()
    };
    let state = http::build_state(
        &cfg,
        &dir.to_string_lossy(),
        rt,
        Some("tok-g4a"),
        Arc::new(Logger::new(crate::config::Level::Error)),
    );
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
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
        (t, c)
    };
    let cookie = format!("mcp_studio_session={tok}");
    let app = control::router(state.clone());

    // 1. Create workspace -> defaults to tool_list_mode = "grouped"
    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "Tool List Mode WS",
                        "project_dir": proj.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created = read_json(create_res).await;
    let ws_id = created["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["data"]["tool_list_mode"], "grouped");

    // 2. PATCH with invalid tool_list_mode -> 422 invalid_config
    let bad_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "tool_list_mode": "bogus" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_patch.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(bad_patch).await["error"]["code"],
        "invalid_config"
    );

    // 3. PATCH to "flat" -> persisted in GET detail and list
    let ok_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "tool_list_mode": "flat" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_patch.status(), StatusCode::OK);
    assert_eq!(read_json(ok_patch).await["data"]["tool_list_mode"], "flat");

    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    assert_eq!(read_json(get_res).await["data"]["tool_list_mode"], "flat");

    // 4. Config-as-Code export writes tool_list_mode, diff detects change, apply restores "grouped"
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
    let mut disk_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(disk_val["tool_list_mode"], "flat");

    disk_val["tool_list_mode"] = json!("grouped");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();

    let diff = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff.status(), StatusCode::OK);
    let diff_j = read_json(diff).await;
    assert_eq!(diff_j["data"]["changes"].as_array().unwrap().len(), 1);
    assert_eq!(diff_j["data"]["changes"][0]["field"], "tool_list_mode");

    let apply = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apply.status(), StatusCode::OK);
    assert_eq!(
        read_json(apply).await["data"]["workspace"]["tool_list_mode"],
        "grouped"
    );

    // 5. Invalid tool_list_mode in mcp-studio.workspace.json is rejected on diff/apply
    disk_val["tool_list_mode"] = json!("unsupported");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();
    let bad_disk = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_disk.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_json(bad_disk).await["error"]["code"],
        "invalid_config_file"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_debt_2_workspace_detail_surfaces_corrupt_ignored_paths_and_export_fails() {
    let (dir, state, cookie, _csrf) = setup_state();
    let proj = dir.join("proj");
    let ws_id = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::create(
            db.conn(),
            &NewWorkspace {
                slug: "t-debt-2-ws".into(),
                title: "T-DEBT-2 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-tdebt2".into(),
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
        db.conn()
            .execute(
                "UPDATE workspace_http_policy SET ignored_paths_json = '{not-valid-json' WHERE workspace_id = ?1",
                rusqlite::params![ws.id],
            )
            .unwrap();
        ws.id
    };

    let app = control::router(state.clone());

    let detail_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_res.status(), StatusCode::OK);
    let detail_j = read_json(detail_res).await;
    assert_eq!(detail_j["data"]["ignored_paths"], json!([]));
    assert_eq!(detail_j["data"]["ignored_paths_corrupt"], true);
    assert!(
        detail_j["data"]["ignored_paths_warning"]
            .as_str()
            .is_some_and(|s| s.contains("ignored_paths_json")),
        "{detail_j}"
    );
    assert_eq!(
        state
            .runtime
            .metrics
            .persist_errors
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    let export_res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let export_j = read_json(export_res).await;
    assert_eq!(export_j["error"]["code"], "db_error");
    assert!(
        export_j["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("ignored_paths_json")),
        "{export_j}"
    );
    assert_eq!(
        state
            .runtime
            .metrics
            .persist_errors
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_43_7_workspace_srp_gate_mode_csrf_audit_and_config_sync() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    let app = control::router(state.clone());

    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "SRP Gate Workspace",
                        "project_dir": proj.to_string_lossy(),
                        "host": "127.0.0.1",
                        "auth_mode": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created_j = read_json(create_res).await;
    let ws_id = created_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created_j["data"]["srp_gate_mode"], "balanced");
    assert_eq!(created_j["data"]["gates"]["srp_gate"], "balanced");

    // Missing CSRF token is rejected fail-closed.
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "srp_gate_mode": "strict" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // Conflicting srp_gate_mode vs gates.srp_gate is rejected 422.
    let conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "srp_gate_mode": "strict", "gates": { "srp_gate": "warn" } })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Valid CSRF PATCH updates workspace-gates.json (without auto-creating project-profile.md)
    // and writes `workspace.gates_updated` audit row.
    let patched = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "gates": { "srp_gate": "strict" },
                        "extra_raw_extensions": [".FBX", "wav"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patched.status(), StatusCode::OK);
    let patched_j = read_json(patched).await;
    assert_eq!(patched_j["data"]["srp_gate_mode"], "strict");
    assert_eq!(patched_j["data"]["gates"]["srp_gate"], "strict");
    assert_eq!(
        patched_j["data"]["extra_raw_extensions"],
        json!(["fbx", "wav"])
    );
    assert!(proj.join(".knowledges/workspace-gates.json").is_file());
    assert!(proj.join(".knowledges/raw-assets-config.json").is_file());
    assert!(
        !proj.join(".knowledges/project-profile.md").exists(),
        "updating workspace gates or raw asset extensions must never auto-create project-profile.md"
    );

    // Denied extension in PATCH returns 422 without overwriting valid config.
    let bad_ext = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "extra_raw_extensions": ["exe"] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ext.status(), StatusCode::UNPROCESSABLE_ENTITY);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let audit_meta: String = conn
            .conn()
            .query_row(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND action = 'workspace.gates_updated' ORDER BY created_at DESC LIMIT 1",
                rusqlite::params![&ws_id],
                |r| r.get(0),
            )
            .unwrap();
        let meta_v: Value = serde_json::from_str(&audit_meta).unwrap();
        assert_eq!(meta_v["field"], "srp_gate");
        assert_eq!(meta_v["before"], "balanced");
        assert_eq!(meta_v["after"], "strict");
    }

    // Config-as-Code export -> mutate gates.srp_gate to "warn" -> diff -> apply roundtrip.
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let exp_j = read_json(exp).await;
    assert_eq!(exp_j["data"]["config"]["gates"]["srp_gate"], "strict");

    let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
    let mut disk_cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    disk_cfg["gates"]["srp_gate"] = json!("warn");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg).unwrap()).unwrap();

    let diff = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff.status(), StatusCode::OK);
    let diff_j = read_json(diff).await;
    assert!(
        diff_j["data"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["field"] == "gates"
                && c["current"]["srp_gate"] == "strict"
                && c["incoming"]["srp_gate"] == "warn"),
        "{diff_j}"
    );

    let applied = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(applied.status(), StatusCode::OK);
    let applied_j = read_json(applied).await;
    assert_eq!(applied_j["data"]["workspace"]["srp_gate_mode"], "warn");
    assert_eq!(applied_j["data"]["workspace"]["gates"]["srp_gate"], "warn");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_44_7_workspace_auto_git_commit_patch_csrf_audit_and_config_sync() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    let app = control::router(state.clone());

    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "Auto Git Commit WS",
                        "project_dir": proj.to_string_lossy(),
                        "host": "127.0.0.1",
                        "auth_mode": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created_j = read_json(create_res).await;
    let ws_id = created_j["data"]["id"].as_str().unwrap().to_string();
    // D56: `auto_git_commit` and `commit_comment_required` are hard-locked invariants,
    // not mutable workspace gate fields.
    assert!(created_j["data"].get("auto_git_commit").is_none());
    assert!(created_j["data"]["gates"].get("auto_git_commit").is_none());
    assert!(
        created_j["data"]["gates"]
            .get("commit_comment_required")
            .is_none()
    );
    let hard_locked = created_j["data"]["hard_locked_invariants"]
        .as_array()
        .unwrap();
    assert!(hard_locked.iter().any(|v| v == "auto_git_commit"));
    assert!(hard_locked.iter().any(|v| v == "commit_comment_required"));

    // Attempting to toggle either hard-locked field via PATCH fails closed (422).
    for payload in [
        json!({ "gates": { "auto_git_commit": false } }),
        json!({ "gates": { "auto_git_commit": true } }),
        json!({ "gates": { "commit_comment_required": false } }),
    ] {
        let rej = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            rej.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "payload={payload}"
        );
    }

    // Export omits hard-locked commit fields; injecting them into mcp-studio.workspace.json fails closed.
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let exp_j = read_json(exp).await;
    assert!(
        exp_j["data"]["config"]["gates"]
            .get("auto_git_commit")
            .is_none()
    );
    assert!(
        exp_j["data"]["config"]["gates"]
            .get("commit_comment_required")
            .is_none()
    );

    let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
    for (key, val) in [
        ("auto_git_commit", json!(false)),
        ("commit_comment_required", json!(false)),
    ] {
        let mut disk_cfg: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        disk_cfg["gates"][key] = val;
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg).unwrap()).unwrap();

        let applied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            applied.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "key={key}"
        );
        disk_cfg["gates"].as_object_mut().unwrap().remove(key);
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg).unwrap()).unwrap();
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_44_8_unified_workspace_gates_csrf_audit_isolation_hard_locked_and_config_sync() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj_a = dir.join("proj_a");
    let proj_b = dir.join("proj_b");
    std::fs::create_dir_all(proj_a.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj_b.join(".knowledges")).unwrap();
    let app = control::router(state.clone());

    let create_ws = |title: &str, proj: &std::path::Path| {
        let app = app.clone();
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        let body = json!({
            "title": title,
            "project_dir": proj.to_string_lossy(),
            "host": "127.0.0.1",
            "auth_mode": "none"
        })
        .to_string();
        async move {
            let res = app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/workspaces")
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
            read_json(res).await
        }
    };

    let ws_a_j = create_ws("Unified Gates Alpha", &proj_a).await;
    let ws_b_j = create_ws("Unified Gates Beta", &proj_b).await;
    let ws_a = ws_a_j["data"]["id"].as_str().unwrap().to_string();
    let ws_b = ws_b_j["data"]["id"].as_str().unwrap().to_string();

    // Defaults: all 4 toggleable quality gates ON; commit_comment_required & auto_git_commit hard-locked (D56).
    assert_eq!(ws_a_j["data"]["gates"]["srp_gate"], "balanced");
    assert_eq!(ws_a_j["data"]["gates"]["commit_parity_gate"], true);
    assert_eq!(ws_a_j["data"]["gates"]["lsp_diagnostic_gate"], true);
    assert_eq!(ws_a_j["data"]["gates"]["verification_gate"], true);
    assert!(
        ws_a_j["data"]["gates"]
            .get("commit_comment_required")
            .is_none()
    );
    assert!(ws_a_j["data"]["gates"].get("auto_git_commit").is_none());
    assert_eq!(ws_a_j["data"]["disabled_primary_gates"], json!([]));
    let hl_a = ws_a_j["data"]["hard_locked_invariants"].as_array().unwrap();
    assert!(hl_a.iter().any(|v| v == "syntax_preflight"));
    assert!(hl_a.iter().any(|v| v == "commit_comment_required"));
    assert!(hl_a.iter().any(|v| v == "auto_git_commit"));

    // Hard-locked invariant cannot be disabled via PATCH (deny_unknown_fields -> 4xx).
    let hard_locked_attempt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_a}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "gates": { "syntax_preflight": false } }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        hard_locked_attempt.status().is_client_error(),
        "hard-locked gate toggle must be rejected: {}",
        hard_locked_attempt.status()
    );

    // Disable the 4 toggleable quality gates on Workspace A only (with CSRF).
    let patch_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_a}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "gates": {
                            "srp_gate": "off",
                            "commit_parity_gate": false,
                            "lsp_diagnostic_gate": false,
                            "verification_gate": false
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_a.status(), StatusCode::OK);
    let patch_a_j = read_json(patch_a).await;
    assert_eq!(patch_a_j["data"]["gates"]["srp_gate"], "off");
    assert_eq!(patch_a_j["data"]["gates"]["commit_parity_gate"], false);
    assert_eq!(patch_a_j["data"]["gates"]["lsp_diagnostic_gate"], false);
    assert_eq!(patch_a_j["data"]["gates"]["verification_gate"], false);
    assert_eq!(
        patch_a_j["data"]["disabled_primary_gates"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    // Workspace B remains strictly isolated (D21) with all defaults intact.
    let get_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_b}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_b.status(), StatusCode::OK);
    let get_b_j = read_json(get_b).await;
    assert_eq!(get_b_j["data"]["gates"]["srp_gate"], "balanced");
    assert_eq!(get_b_j["data"]["gates"]["commit_parity_gate"], true);
    assert_eq!(get_b_j["data"]["gates"]["lsp_diagnostic_gate"], true);
    assert_eq!(get_b_j["data"]["gates"]["verification_gate"], true);
    assert_eq!(get_b_j["data"]["disabled_primary_gates"], json!([]));

    // Audit log recorded all 4 `workspace.gates_updated` entries with actor + before -> after.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let mut stmt = conn
            .conn()
            .prepare(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND action = 'workspace.gates_updated'",
            )
            .unwrap();
        let rows: Vec<Value> = stmt
            .query_map(rusqlite::params![&ws_a], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|res| serde_json::from_str::<Value>(&res.unwrap()).unwrap())
            .collect();
        assert_eq!(rows.len(), 4, "expected 4 gate audit rows: {rows:?}");
        for expected_field in [
            "srp_gate",
            "commit_parity_gate",
            "lsp_diagnostic_gate",
            "verification_gate",
        ] {
            assert!(
                rows.iter()
                    .any(|r| r["field"] == expected_field && r["actor_user_id"].is_number()),
                "missing audit row for {expected_field}: {rows:?}"
            );
        }
    }

    // Config-as-Code export + reject hard-locked key in mcp-studio.workspace.json + valid apply roundtrip.
    let exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_a}/config-sync/export"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp.status(), StatusCode::OK);
    let exp_j = read_json(exp).await;
    assert_eq!(
        exp_j["data"]["config"]["gates"]["commit_parity_gate"],
        false
    );
    assert_eq!(exp_j["data"]["config"]["gates"]["verification_gate"], false);

    let cfg_path = proj_a.join(WORKSPACE_CONFIG_FILENAME);
    let mut disk_cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    disk_cfg["gates"]["publish_atomic"] = json!(false);
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg).unwrap()).unwrap();

    let bad_apply = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_a}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_apply.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Fix disk config to re-enable commit_parity_gate & verification_gate, then apply.
    disk_cfg["gates"]
        .as_object_mut()
        .unwrap()
        .remove("publish_atomic");
    disk_cfg["gates"]["commit_parity_gate"] = json!(true);
    disk_cfg["gates"]["verification_gate"] = json!(true);
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg).unwrap()).unwrap();

    let ok_apply = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_a}/config-sync/apply"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_apply.status(), StatusCode::OK);
    let ok_apply_j = read_json(ok_apply).await;
    assert_eq!(
        ok_apply_j["data"]["workspace"]["gates"]["commit_parity_gate"],
        true
    );
    assert_eq!(
        ok_apply_j["data"]["workspace"]["gates"]["verification_gate"],
        true
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn orphan_dirs_list_guards_and_double_confirmed_delete() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-orphan-dirs-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root = dir.join("projects");
    let active_dir = root.join("active-proj");
    let orphan_dir = root.join("old-proj");
    let hidden_dir = root.join(".hidden-cache");
    let nested_dir = orphan_dir.join("sub");
    std::fs::create_dir_all(&active_dir).unwrap();
    std::fs::create_dir_all(&nested_dir).unwrap();
    std::fs::write(nested_dir.join("note.txt"), "leftover").unwrap();
    std::fs::create_dir_all(&hidden_dir).unwrap();
    std::fs::write(root.join("readme.txt"), "not a dir").unwrap();

    #[cfg(unix)]
    let outside_dir = {
        let out = dir.join("outside");
        std::fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&out, root.join("sym-proj")).unwrap();
        out
    };

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        b"test-pepper-orphan".to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![root.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![root.clone()],
        ..Default::default()
    };
    let logger = Arc::new(Logger::new(crate::config::Level::Error));
    let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
    let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
    let (tok, csrf) = {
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
        (t, c)
    };
    let cookie = format!("{}={tok}", control::SESSION_COOKIE);
    let app = control::router(state.clone());

    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "Active Workspace",
                        "project_dir": active_dir.to_string_lossy(),
                        "host": "127.0.0.1",
                        "auth_mode": "none",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // 1. GET lists only `old-proj` (excludes active, hidden, file, symlink).
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/workspaces/orphan-dirs")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_j = read_json(listed).await;
    assert_eq!(listed_j["data"]["trusted_roots_configured"], true);
    let items = listed_j["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "old-proj");

    // 2. Reject missing acknowledgment, wrong confirm_name, active dir, root, nested, and symlink.
    let reject_cases = [
        (
            orphan_dir.clone(),
            "old-proj",
            false,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            orphan_dir.clone(),
            "wrong-name",
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            active_dir.clone(),
            "active-proj",
            true,
            StatusCode::CONFLICT,
        ),
        (
            root.clone(),
            "projects",
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            nested_dir.clone(),
            "sub",
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            hidden_dir.clone(),
            ".hidden-cache",
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];
    for (path, confirm, ack, expected_status) in reject_cases {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/workspaces/orphan-dirs")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "path": path.to_string_lossy(),
                            "confirm_name": confirm,
                            "acknowledged": ack,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected_status, "path={path:?}");
    }
    #[cfg(unix)]
    {
        let sym_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/workspaces/orphan-dirs")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "path": root.join("sym-proj").to_string_lossy(),
                            "confirm_name": "sym-proj",
                            "acknowledged": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sym_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(outside_dir.is_dir());
    }
    assert!(orphan_dir.is_dir());
    assert!(active_dir.is_dir());

    // 3. Valid double-confirmed DELETE removes `old-proj` and logs audit row.
    let del_ok = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/workspaces/orphan-dirs")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "path": orphan_dir.to_string_lossy(),
                        "confirm_name": "old-proj",
                        "acknowledged": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);
    assert!(!orphan_dir.exists());
    assert!(active_dir.is_dir());

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let audit_count: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'workspace.orphan_dir_deleted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1);
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn workspace_save_settings_git_identity_init_sync_and_failure_notification() {
    let (dir, state, cookie, csrf) = setup_state();
    let proj = dir.join("git-proj");
    std::fs::create_dir_all(&proj).unwrap();
    let app = control::router(state.clone());

    // 1. Create workspace with uninitialized project_dir (no `.git` yet).
    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "Git Identity WS",
                        "project_dir": proj.to_string_lossy(),
                        "host": "127.0.0.1",
                        "auth_mode": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created_j = read_json(create_res).await;
    let ws_id = created_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created_j["data"]["git_identity"]["is_repo"], false);
    assert_eq!(created_j["data"]["git_identity"]["configured"], false);
    assert!(!proj.join(".git").exists());

    // 2. Reject invalid / missing Git Name or Email with 422 invalid_git_identity.
    for bad in [
        json!({ "git_name": "", "git_email": "dev@example.com" }),
        json!({ "git_name": "Dev", "git_email": "not-an-email" }),
        json!({ "git_name": "-badflag", "git_email": "dev@example.com" }),
        json!({ "git_organisation": "Acme Org" }),
    ] {
        let rej = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(bad.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rej.status(), StatusCode::UNPROCESSABLE_ENTITY, "body={bad}");
        let rj = read_json(rej).await;
        assert_eq!(rj["error"]["code"], "invalid_git_identity", "body={bad}");
    }

    // 3. First valid Save Settings initializes `.git` and writes local name/email/organisation.
    let p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "description": "Initial Git configured",
                        "git_name": "Alice Dev",
                        "git_email": "alice@example.com",
                        "git_organisation": "Acme Labs"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    let p1_j = read_json(p1).await;
    assert_eq!(p1_j["meta"]["git_setup"]["ok"], true);
    assert_eq!(p1_j["meta"]["git_setup"]["git_initialized"], true);
    assert_eq!(p1_j["meta"]["git_setup"]["config_updated"], true);
    assert_eq!(p1_j["data"]["git_identity"]["is_repo"], true);
    assert_eq!(p1_j["data"]["git_identity"]["configured"], true);
    assert_eq!(p1_j["data"]["git_identity"]["name"], "Alice Dev");
    assert_eq!(p1_j["data"]["git_identity"]["email"], "alice@example.com");
    assert_eq!(p1_j["data"]["git_identity"]["organisation"], "Acme Labs");
    assert!(proj.join(".git").exists());

    // 4. Re-saving identical values is a no-op (`config_updated == false`, `git_initialized == false`).
    let p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "git_name": "Alice Dev",
                        "git_email": "alice@example.com",
                        "git_organisation": "Acme Labs"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p2.status(), StatusCode::OK);
    let p2_j = read_json(p2).await;
    assert_eq!(p2_j["meta"]["git_setup"]["ok"], true);
    assert_eq!(p2_j["meta"]["git_setup"]["git_initialized"], false);
    assert_eq!(p2_j["meta"]["git_setup"]["config_updated"], false);

    // 5. Updating name/email and clearing optional organisation updates `.git/config` directly.
    let p3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "git_name": "Bob Maintainer",
                        "git_email": "bob@example.org",
                        "git_organisation": ""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p3.status(), StatusCode::OK);
    let p3_j = read_json(p3).await;
    assert_eq!(p3_j["meta"]["git_setup"]["ok"], true);
    assert_eq!(p3_j["meta"]["git_setup"]["config_updated"], true);
    assert_eq!(p3_j["data"]["git_identity"]["name"], "Bob Maintainer");
    assert_eq!(p3_j["data"]["git_identity"]["email"], "bob@example.org");
    assert_eq!(p3_j["data"]["git_identity"]["organisation"], "");

    // 6. Direct edit via `git config --local` is immediately reflected by GET (single source of truth).
    let cfg_out = std::process::Command::new("git")
        .args(["config", "--local", "user.name", "Terminal Override"])
        .current_dir(&proj)
        .output()
        .unwrap();
    assert!(cfg_out.status.success());
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    let get_j = read_json(get_res).await;
    assert_eq!(get_j["data"]["git_identity"]["name"], "Terminal Override");

    // 7. When Git setup cannot run (missing `project_dir`), settings STILL save and failure is surfaced.
    let create_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workspaces")
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "title": "No Dir Git WS",
                        "host": "127.0.0.1",
                        "auth_mode": "none"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_empty.status(), StatusCode::CREATED);
    let empty_id = read_json(create_empty).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{empty_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "description": "Saved even without git",
                        "git_name": "Alice Dev",
                        "git_email": "alice@example.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p_fail.status(), StatusCode::OK);
    let pf_j = read_json(p_fail).await;
    assert_eq!(pf_j["data"]["description"], "Saved even without git");
    assert_eq!(pf_j["meta"]["git_setup"]["ok"], false);
    assert!(
        pf_j["meta"]["git_setup"]["error"]
            .as_str()
            .is_some_and(|s| s.contains("project_dir"))
    );

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cfg_audits: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'workspace.git_configured'",
                rusqlite::params![&ws_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cfg_audits, 2);
        let fail_audits: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'workspace.git_setup_failed'",
                rusqlite::params![&empty_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fail_audits, 1);
    }

    std::fs::remove_dir_all(&dir).ok();
}
