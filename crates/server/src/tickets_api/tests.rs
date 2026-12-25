use super::*;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use crate::config::{Config, Level};
use crate::control::{self, SESSION_COOKIE};
use crate::http::build_state;
use crate::logging::Logger;
use crate::tools::ToolRuntime;

const CP_HOST: &str = "127.0.0.1:8787";

async fn read_json(res: Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

#[tokio::test]
async fn f9_control_plane_tickets_list_detail_notes_sse_and_delete_sync() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-tickets-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let ws = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "board-ws".into(),
            title: "Board WS".into(),
            description: String::new(),
            project_dir: proj.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-board".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();
    let ticket = repo::create_ticket_with_manifest(
            db.conn(),
            &ws.id,
            "Implement board UI",
            "Build Tickets tab",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"crates/server/src/assets/app.js","symbol":"renderTicketDetail"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            None,
            20,
        )
        .unwrap();

    let rt = ToolRuntime::new(db, 60_000);
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-f9-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator account
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-f9-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-f9-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45000))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Subscribe to real-time SSE events before posting note
    let mut sse_rx = state.control.subscribe_events();

    // 0. Record an active body_uuid session, list via GET /sessions, and rename alias via PATCH
    let sess_uuid = "11111111-2222-3333-4444-555555555555";
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws.id,
            sess_uuid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-x"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now_ms(),
        )
        .unwrap();
        conn.conn()
            .execute(
                "UPDATE tickets SET mcp_session_id = ?1 WHERE workspace_id = ?2 AND id = ?3",
                rusqlite::params![sess_uuid, &ws.id, &ticket.id],
            )
            .unwrap();
    }
    let sess_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/sessions", ws.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess_list.status(), StatusCode::OK);
    let sess_body = read_json(sess_list).await;
    assert_eq!(sess_body["data"]["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(sess_body["data"]["sessions"][0]["session_id"], sess_uuid);

    let rename_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/sessions/{}/alias",
                    ws.id, sess_uuid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "alias": "Planner" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_res.status(), StatusCode::OK);
    let rename_body = read_json(rename_res).await;
    assert_eq!(rename_body["data"]["session"]["alias"], "Planner");

    // 1. GET /tickets lists the created ticket with session_alias = "Planner"
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/tickets", ws.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_body = read_json(list_res).await;
    assert_eq!(list_body["data"]["tickets"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["data"]["tickets"][0]["id"], ticket.id);
    assert_eq!(list_body["data"]["tickets"][0]["ticket_type"], "feature");
    assert_eq!(
        list_body["data"]["tickets"][0]["files"][0]["symbol"],
        "renderTicketDetail"
    );
    assert_eq!(list_body["data"]["tickets"][0]["mcp_session_id"], sess_uuid);
    assert_eq!(list_body["data"]["tickets"][0]["session_alias"], "Planner");

    // 2. POST /tickets/{id}/notes rejects empty note (422) and accepts valid note (201 + SSE)
    let empty_note = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/notes",
                    ws.id, ticket.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({ "category": "rule_wrong", "note": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_note.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let add_note = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/notes",
                    ws.id, ticket.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({ "category": "scope_wrong", "note": "Keep UI free of innerHTML" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_note.status(), StatusCode::CREATED);
    let mut note_event = None;
    while let Ok((ev_name, ev_data)) = sse_rx.try_recv() {
        if ev_name == "ticket.note_added" {
            note_event = Some(ev_data);
            break;
        }
    }
    let ev_data = note_event.expect("expected ticket.note_added SSE event");
    assert!(ev_data.contains("Keep UI free of innerHTML"));

    // 3. GET /tickets/{id} returns ticket details & pending note
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws.id, ticket.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    let detail = read_json(get_res).await;
    assert_eq!(detail["data"]["notes"].as_array().unwrap().len(), 1);
    assert_eq!(detail["data"]["ticket"]["pending_notes"], 1);
    assert_eq!(detail["data"]["ticket"]["ticket_type"], "feature");
    assert_eq!(
        detail["data"]["ticket"]["files"][0]["path"],
        "crates/server/src/assets/app.js"
    );

    // 4. DELETE /tickets/{id} rejects empty reason (422) and syncs `.knowledges/` on valid reason
    let del_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws.id, ticket.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "reason": "" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let del_ok = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws.id, ticket.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({ "reason": "Finished in Phase 9" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);
    let plan_after = std::fs::read_to_string(proj.join(".knowledges/docs/plan.md")).unwrap();
    assert!(plan_after.contains("## Ticket Log"));
    assert!(plan_after.contains("User (operator)"));
    assert!(plan_after.contains("Finished in Phase 9"));
    let hist_after = std::fs::read_to_string(proj.join(".knowledges/ticket-history.md")).unwrap();
    assert!(hist_after.contains(&ticket.id));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f12_control_plane_plans_list_detail_approve_reject_and_sse() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-plans-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/prd.md"), "# PRD\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let ws = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "plans-ws".into(),
            title: "Plans WS".into(),
            description: String::new(),
            project_dir: proj.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-plans".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();
    let plan = mcp_studio_storage::plans::create_plan(
            db.conn(),
            &ws.id,
            &mcp_studio_storage::plans::NewPlan {
                title: "Sprint 1",
                goal: "Ship guided workflow",
                kind: mcp_studio_core::plans::PlanKind::Sprint,
                knowledge_refs_json: r#"[".knowledges/docs/prd.md"]"#,
                milestones_json: r#"[{"id":"M1","title":"Core","exit_criteria":["tests green"]}]"#,
                draft_tickets_json: r#"[{"ref_key":"T1","milestone":"M1","title":"Create mod","files":[{"op":"create","path":"src/m.rs"}]}]"#,
                created_by_agent: Some("agent-1"),
            },
            20,
        )
        .unwrap();

    let rt = ToolRuntime::new(db, 60_000);
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-f12-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-f12-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-f12-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    let mut sse_rx = state.control.subscribe_events();

    // 1. GET /plans
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/plans", ws.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_body = read_json(list_res).await;
    assert_eq!(list_body["data"]["plans"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["data"]["plans"][0]["id"], plan.id);

    // 2. POST /plans/{plan_id}/approve -> status ready + approved=true + SSE `plan.updated`
    let approve_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/plans/{}/approve",
                    ws.id, plan.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_res.status(), StatusCode::OK);
    let approve_body = read_json(approve_res).await;
    assert_eq!(approve_body["data"]["plan"]["approved"], true);
    assert_eq!(approve_body["data"]["plan"]["status"], "ready");

    let mut plan_ev = None;
    while let Ok((ev_name, ev_data)) = sse_rx.try_recv() {
        if ev_name == "plan.updated" {
            plan_ev = Some(ev_data);
            break;
        }
    }
    assert!(plan_ev.is_some(), "expected plan.updated SSE event");

    // 3. GET /plans/{plan_id}
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/plans/{}", ws.id, plan.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    let get_body = read_json(get_res).await;
    assert_eq!(
        get_body["data"]["draft_tickets"].as_array().unwrap().len(),
        1
    );

    // 4. POST /plans/{plan_id}/reject -> returns to draft & clears approval
    let reject_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/plans/{}/reject",
                    ws.id, plan.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({ "reason": "Split M1 into 2 tickets" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reject_res.status(), StatusCode::OK);
    let reject_body = read_json(reject_res).await;
    assert_eq!(reject_body["data"]["plan"]["approved"], false);
    assert_eq!(reject_body["data"]["plan"]["status"], "draft");

    // 4. PATCH /sessions/{session_id}/ticket-create -> grants & revokes delegation + SSE
    let sess_key = "33333333-1111-4222-8333-444444444444";
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws.id,
            sess_key,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now_ms(),
        )
        .unwrap();
    }
    let grant_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/sessions/{}/ticket-create",
                    ws.id, sess_key
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "delegated": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grant_res.status(), StatusCode::OK);
    let grant_body = read_json(grant_res).await;
    assert_eq!(
        grant_body["data"]["session"]["ticket_create_delegated"],
        true
    );

    let revoke_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/sessions/{}/ticket-create",
                    ws.id, sess_key
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "delegated": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_res.status(), StatusCode::OK);
    let revoke_body = read_json(revoke_res).await;
    assert_eq!(
        revoke_body["data"]["session"]["ticket_create_delegated"],
        false
    );

    // 5. PATCH /sessions/{session_id}/lsp-exec -> grants & revokes LSP delegation + SSE
    let lsp_grant_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/sessions/{}/lsp-exec",
                    ws.id, sess_key
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "delegated": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lsp_grant_res.status(), StatusCode::OK);
    let lsp_grant_body = read_json(lsp_grant_res).await;
    assert_eq!(
        lsp_grant_body["data"]["session"]["lsp_exec_delegated"],
        true
    );

    let lsp_revoke_res = app
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/sessions/{}/lsp-exec",
                    ws.id, sess_key
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "delegated": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lsp_revoke_res.status(), StatusCode::OK);
    let lsp_revoke_body = read_json(lsp_revoke_res).await;
    assert_eq!(
        lsp_revoke_body["data"]["session"]["lsp_exec_delegated"],
        false
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f22_control_plane_request_review_ownership_and_sse() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-f22-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let ws = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "f22-ws".into(),
            title: "F22 WS".into(),
            description: String::new(),
            project_dir: proj.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-f22".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();

    let creator_sid = "aaaa2222-1111-4111-8111-111111111111";
    mcp_studio_storage::mcp_sessions::upsert_session(
        db.conn(),
        &ws.id,
        creator_sid,
        mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
        Some("worker-1"),
        "2025-06-18",
        mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
        20,
    )
    .unwrap();
    mcp_studio_storage::mcp_sessions::set_alias(
        db.conn(),
        &ws.id,
        creator_sid,
        "Reporter",
        "oauth",
        Some("worker-1"),
        21,
    )
    .unwrap();

    let t_approve = repo::create_ticket_request(
        db.conn(),
        &ws.id,
        &repo::TicketRequestInput {
            title: "Approve via UI",
            description: "",
            ticket_type: mcp_studio_core::tickets::TicketCategory::Bugfix,
            reason: "null ptr check",
            evidence: "panic at line 12",
            urgency: mcp_studio_core::tickets::RequestUrgency::Emergency,
            creator_session_id: creator_sid,
            blocked_ticket_id: None,
            files_json: r#"[{"op":"update","path":"src/a.rs"}]"#,
            knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
        },
        30,
    )
    .unwrap();
    let t_reject = repo::create_ticket_request(
        db.conn(),
        &ws.id,
        &repo::TicketRequestInput {
            title: "Reject via UI",
            description: "",
            ticket_type: mcp_studio_core::tickets::TicketCategory::Bugfix,
            reason: "out of scope",
            evidence: "",
            urgency: mcp_studio_core::tickets::RequestUrgency::Normal,
            creator_session_id: creator_sid,
            blocked_ticket_id: None,
            files_json: r#"[{"op":"update","path":"src/b.rs"}]"#,
            knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
        },
        31,
    )
    .unwrap();

    let rt = ToolRuntime::new(db, 60_000);
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-f22-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-f22-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-f22-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45002))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    let mut sse_rx = state.control.subscribe_events();

    // 1. GET /tickets/{id} returns D40 metadata + creator alias
    let detail_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws.id, t_approve.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_res.status(), StatusCode::OK);
    let detail = read_json(detail_res).await;
    assert_eq!(detail["data"]["ticket"]["created_by_alias"], "Reporter");
    assert_eq!(detail["data"]["ticket"]["request_urgency"], "emergency");
    assert_eq!(detail["data"]["ticket"]["request_reason"], "null ptr check");
    assert_eq!(
        detail["data"]["ticket"]["request_evidence"],
        "panic at line 12"
    );

    // 1b. Approve rejects unknown free-form blocked-scope fields (`AUD-D40-04` parity with MCP).
    for forbidden_key in ["blocked_files", "parent_files"] {
        let rej_unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{}/tickets/{}/approve-request",
                        ws.id, t_approve.id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "open_to_others": false,
                            forbidden_key: [{ "op": "update", "path": "src/unrelated.rs" }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rej_unknown.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let rej_body = read_json(rej_unknown).await;
        assert_eq!(rej_body["error"]["code"], "invalid_json");
    }

    // 2. Approve keeping creator ownership (`open_to_others: false`) -> SSE `ticket.updated`
    let app_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/approve-request",
                    ws.id, t_approve.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "open_to_others": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_res.status(), StatusCode::OK);
    let app_body = read_json(app_res).await;
    assert_eq!(app_body["data"]["state"], "open");
    assert_eq!(app_body["data"]["created_by_session_id"], creator_sid);

    // 3. Release ownership -> clears `created_by_session_id`
    let rel_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/release-ownership",
                    ws.id, t_approve.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "reason": "open to team" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_res.status(), StatusCode::OK);
    let rel_body = read_json(rel_res).await;
    assert_eq!(rel_body["data"]["state"], "open");
    assert!(rel_body["data"]["created_by_session_id"].is_null());

    // 4. Reject request requires non-empty reason (422) and cancels on valid reason
    let rej_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/reject-request",
                    ws.id, t_reject.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "reason": "   " }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rej_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let rej_ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/reject-request",
                    ws.id, t_reject.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "reason": "duplicate" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rej_ok.status(), StatusCode::OK);
    assert_eq!(read_json(rej_ok).await["data"]["state"], "cancelled");

    let mut updated_events = 0usize;
    while let Ok((ev, _)) = sse_rx.try_recv() {
        if ev == "ticket.updated" {
            updated_events += 1;
        }
    }
    assert_eq!(updated_events, 3);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g32_automated_ticket_verification_gates_and_operator_override() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g32-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let ws = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "g32-ws".into(),
            title: "Gate G32 WS".into(),
            description: String::new(),
            project_dir: proj.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-g32".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();

    // Register a failing required command and a passing required command.
    let (fail_cmd, pass_cmd) = {
        let conn = db.conn();
        let c1 = mcp_studio_storage::commands::create(
            conn,
            &ws.id,
            &mcp_studio_storage::commands::NewWorkspaceCommand {
                alias: "lint".into(),
                command: "echo lint-error && exit 1".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: "Workspace linter".into(),
                require_for_ticket_done: true,
            },
            11,
        )
        .unwrap();
        let c2 = mcp_studio_storage::commands::create(
            conn,
            &ws.id,
            &mcp_studio_storage::commands::NewWorkspaceCommand {
                alias: "test".into(),
                command: "echo tests-passed".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: "Workspace unit tests".into(),
                require_for_ticket_done: true,
            },
            12,
        )
        .unwrap();
        (c1, c2)
    };

    let t1 = repo::create_ticket_with_manifest(
        db.conn(),
        &ws.id,
        "Implement feature with gate",
        "Must pass lint & test",
        Some(mcp_studio_core::tickets::TicketCategory::Feature),
        r#"[{"op":"update","path":"src/lib.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        None,
        20,
    )
    .unwrap();
    let t2 = repo::create_ticket_with_manifest(
        db.conn(),
        &ws.id,
        "Hotfix requiring operator override",
        "Bypass failing lint",
        Some(mcp_studio_core::tickets::TicketCategory::Bugfix),
        r#"[{"op":"update","path":"src/lib.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        None,
        21,
    )
    .unwrap();

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![proj.clone()],
    );
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt.clone(),
        Some("tok-g32-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator account
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-g32-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-g32-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45032))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Claim & advance t1 to `review`
    for payload in [
        json!({ "name": "ticket.claim", "arguments": { "ticket_id": t1.id } }),
        json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "in_progress" } }),
        json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "review" } }),
    ] {
        rt.call_in_workspace(&ws.id, "agent-1", &payload)
            .await
            .unwrap();
    }

    // 1. Transition to `done` BEFORE running required commands is blocked with `verification_gate_failed`
    let blocked_missing = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "done" } }),
            )
            .await
            .unwrap_err();
    assert_eq!(blocked_missing.code, "verification_gate_failed");
    let parsed_err: Value = serde_json::from_str(&blocked_missing.message).unwrap();
    assert_eq!(parsed_err["missing_aliases"], json!(["lint", "test"]));

    // 2. Run `lint` (exits 1) and `test` (exits 0) for `t1` -> `done` still blocked due to `lint`
    let lint_run = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "cmd.exec", "arguments": { "alias": "lint", "ticket_id": t1.id, "wait_ms": 5000 } }),
            )
            .await
            .unwrap();
    assert_eq!(lint_run["exit_code"], 1);

    let test_run = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "cmd.exec", "arguments": { "alias": "test", "ticket_id": t1.id, "wait_ms": 5000 } }),
            )
            .await
            .unwrap();
    assert_eq!(test_run["exit_code"], 0);

    let blocked_failed = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "done" } }),
            )
            .await
            .unwrap_err();
    assert_eq!(blocked_failed.code, "verification_gate_failed");
    let parsed_err2: Value = serde_json::from_str(&blocked_failed.message).unwrap();
    assert_eq!(parsed_err2["missing_aliases"], json!(["lint"]));

    // 3. Fix `lint` command in Dashboard (`PATCH /commands/{id}`) and re-run -> passes!
    let patch_lint = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/workspaces/{}/commands/{}",
                    ws.id, fail_cmd.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({ "command": "echo lint-ok", "require_for_ticket_done": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_lint.status(), StatusCode::OK);
    assert_eq!(
        read_json(patch_lint).await["data"]["require_for_ticket_done"],
        true
    );

    let lint_ok_run = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "cmd.exec", "arguments": { "alias": "lint", "ticket_id": t1.id, "wait_ms": 5000 } }),
            )
            .await
            .unwrap();
    assert_eq!(lint_ok_run["exit_code"], 0);

    // 4. New mutation on `t1` (`buffer.open` + `buffer.patch`) invalidates prior evidence -> `stale`!
    rt.call_in_workspace(
            &ws.id,
            "agent-1",
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "in_progress" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace(
            &ws.id,
            "agent-1",
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t1.id, "path": "src/lib.rs" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace(
        &ws.id,
        "agent-1",
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t1.id,
                "path": "src/lib.rs",
                "target": "pub fn v() -> i32 { 1 }",
                "replacement": "pub fn v() -> i32 { 2 }"
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws.id,
        "agent-1",
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": t1.id,
                "comment": "Update lib.rs version helper return value for verification gate test"
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws.id,
        "agent-1",
        &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "review" } }),
    )
    .await
    .unwrap();

    let blocked_stale = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "done" } }),
            )
            .await
            .unwrap_err();
    assert_eq!(blocked_stale.code, "verification_gate_failed");

    // Re-run both required commands after commit -> `ticket.update(done)` succeeds!
    for alias in [&fail_cmd.alias, &pass_cmd.alias] {
        let run = rt
                .call_in_workspace(
                    &ws.id,
                    "agent-1",
                    &json!({ "name": "cmd.exec", "arguments": { "alias": alias, "ticket_id": t1.id, "wait_ms": 5000 } }),
                )
                .await
                .unwrap();
        assert_eq!(run["exit_code"], 0);
    }
    let done_ok = rt
            .call_in_workspace(
                &ws.id,
                "agent-1",
                &json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "done" } }),
            )
            .await
            .unwrap();
    assert_eq!(done_ok["state"], "done");

    // 5. Operator override on `t2` requires non-empty `reason` (422), then succeeds (200) and writes `audit_log`
    for payload in [
        json!({ "name": "ticket.claim", "arguments": { "ticket_id": t2.id } }),
        json!({ "name": "ticket.update", "arguments": { "ticket_id": t2.id, "state": "in_progress" } }),
    ] {
        rt.call_in_workspace(&ws.id, "agent-2", &payload)
            .await
            .unwrap();
    }

    let detail_t2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/tickets/{}", ws.id, t2.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_t2.status(), StatusCode::OK);
    let detail_t2_json = read_json(detail_t2).await;
    assert_eq!(
        detail_t2_json["data"]["verification_summary"]["required_count"],
        2
    );
    assert_eq!(
        detail_t2_json["data"]["verification_summary"]["all_passed"],
        false
    );

    let override_no_reason = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/override-verification",
                    ws.id, t2.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(json!({ "reason": "   " }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        override_no_reason.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let override_ok = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{}/tickets/{}/override-verification",
                        ws.id, t2.id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({ "reason": "Emergency production hotfix verified manually", "mark_done": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
    assert_eq!(override_ok.status(), StatusCode::OK);
    let ov_body = read_json(override_ok).await;
    assert_eq!(ov_body["data"]["overridden"], true);
    assert_eq!(ov_body["data"]["state"], "done");
    assert_eq!(
        ov_body["data"]["bypassed_gates"].as_array().unwrap().len(),
        2
    );

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let audit_count: i64 = conn
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.verification_override'",
                    rusqlite::params![&ws.id, &t2.id],
                    |r| r.get(0),
                )
                .unwrap();
        assert_eq!(audit_count, 1);
        let changes_count =
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), &ws.id).unwrap();
        // 1 from buffer.commit on t1 + 1 from ticket.update(done) on t1 + 1 from override-verification on t2
        assert_eq!(changes_count, 3);
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g33_ticket_unified_diff_inspector_redaction_and_memory_guard() {
    const MIB: u64 = 1024 * 1024;
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g33-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    let proj_other = dir.join("proj-other");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(&proj_other).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        r#"pub fn greet() -> &'static str { "hi" }
"#,
    )
    .unwrap();
    std::fs::write(
        proj.join("src/legacy.rs"),
        "pub fn obsolete() -> i32 { 0 }\n",
    )
    .unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();

    let (ws, ws_other) = {
        let conn = db.conn();
        let w1 = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g33-ws".into(),
                title: "Gate G33 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g33".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: r#"["secrets/",".env"]"#.into(),
            },
            10,
        )
        .unwrap();
        let w2 = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g33-other".into(),
                title: "Other WS".into(),
                description: String::new(),
                project_dir: proj_other.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g33-other".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            11,
        )
        .unwrap();
        (w1, w2)
    };

    let t1 = repo::create_ticket_with_manifest(
            db.conn(),
            &ws.id,
            "Inspect virtual buffer unified diff",
            "Create, update, and delete files",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/lib.rs","symbol":"greet"},{"op":"create","path":"src/new_mod.rs"},{"op":"delete","path":"src/legacy.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            None,
            20,
        )
        .unwrap();

    let t_other = repo::create_ticket_with_manifest(
        db.conn(),
        &ws_other.id,
        "Other workspace ticket",
        "Must stay isolated",
        Some(mcp_studio_core::tickets::TicketCategory::Feature),
        r#"[{"op":"create","path":"src/other.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        None,
        21,
    )
    .unwrap();

    // Seed an ignored `.env` provenance row to verify `ignored_paths` filtering.
    mcp_studio_storage::edit_provenance::record_entry(
        db.conn(),
        &ws.id,
        &t1.id,
        "agent-1",
        ".env",
        "published",
        "h0",
        "h1",
        "",
        "--- a/.env\n+++ b/.env\n@@ -0,0 +1,1 @@\n+TOP_SECRET=should-never-appear\n",
        22,
    )
    .unwrap();

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![proj.clone(), proj_other.clone()],
    );
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt.clone(),
        Some("tok-g33-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator session
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-g33-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-g33-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45033))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();

    // Claim t1 and open virtual buffers for update, create, and staged delete
    for payload in [
        json!({ "name": "ticket.claim", "arguments": { "ticket_id": t1.id } }),
        json!({ "name": "ticket.update", "arguments": { "ticket_id": t1.id, "state": "in_progress" } }),
        json!({ "name": "buffer.open", "arguments": { "ticket_id": t1.id, "path": "src/lib.rs" } }),
        json!({
            "name": "symbol.replace",
            "arguments": {
                "ticket_id": t1.id,
                "path": "src/lib.rs",
                "symbol": "greet",
                "content": r#"pub fn greet() -> &'static str { "hello-g33" }"#
            }
        }),
        json!({ "name": "buffer.open", "arguments": { "ticket_id": t1.id, "path": "src/new_mod.rs" } }),
        json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t1.id,
                "path": "src/new_mod.rs",
                "start": 0,
                "end": 0,
                "replacement": "pub const API_KEY: &str = \"sk-live-secret-999\";\npub const AUTH: &str = \"Bearer super-secret-jwt\";\n"
            }
        }),
        json!({ "name": "buffer.open", "arguments": { "ticket_id": t1.id, "path": "src/legacy.rs" } }),
    ] {
        rt.call_in_workspace(&ws.id, "agent-1", &payload)
            .await
            .unwrap();
    }

    // 1. GET /tickets/{t1}/diff returns virtual_buffer diffs for all 3 files with redaction & ignored exclusion
    let diff_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff",
                    ws.id, t1.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff_res.status(), StatusCode::OK);
    let diff_body = read_json(diff_res).await;
    let files = diff_body["data"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(diff_body["data"]["summary"]["redacted"], true);
    assert_eq!(diff_body["data"]["summary"]["excluded_ignored"], 1);

    let serialized = diff_body.to_string();
    assert!(!serialized.contains("sk-live-secret-999"));
    assert!(!serialized.contains("super-secret-jwt"));
    assert!(!serialized.contains("should-never-appear"));
    assert!(serialized.contains("[REDACTED]"));
    let lib_diff = files.iter().find(|f| f["path"] == "src/lib.rs").unwrap()["unified_diff"]
        .as_str()
        .unwrap();
    assert!(lib_diff.contains(r#"+pub fn greet() -> &'static str { "hello-g33" }"#));

    // 2. Cross-workspace ticket ID & path traversal are rejected
    let cross_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff",
                    ws.id, t_other.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_res.status(), StatusCode::NOT_FOUND);

    let trav_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff?path=../Cargo.toml",
                    ws.id, t1.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trav_res.status(), StatusCode::BAD_REQUEST);

    // 3. Large diff (> 96 KiB) is truncated cleanly with `truncated: true`
    let big_line = format!("// {}\n", "x".repeat(200));
    let big_payload = big_line.repeat(600);
    rt.call_in_workspace(
        &ws.id,
        "agent-1",
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t1.id,
                "path": "src/new_mod.rs",
                "unit": "large_comment_block",
                "start": 0,
                "end": 0,
                "replacement": big_payload
            }
        }),
    )
    .await
    .unwrap();

    let trunc_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff?path=src/new_mod.rs",
                    ws.id, t1.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trunc_res.status(), StatusCode::OK);
    let trunc_body = read_json(trunc_res).await;
    assert_eq!(trunc_body["data"]["summary"]["truncated"], true);
    assert_eq!(trunc_body["data"]["files"][0]["truncated"], true);

    // 4. Under ResourceGovernor L3 survival_freeze, diff endpoint sheds load with 503 memory_pressure + Retry-After
    rt.governor.update_host_metrics(
        mcp_studio_core::resources::HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        5_000,
    );
    let pressure_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff",
                    ws.id, t1.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pressure_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(pressure_res.headers().get("retry-after").is_some());
    let pressure_body = read_json(pressure_res).await;
    assert_eq!(pressure_body["error"]["code"], "memory_pressure");

    // Recover pressure and commit buffers -> diff endpoint falls back to `committed_provenance`
    rt.governor.update_host_metrics(
        mcp_studio_core::resources::HostMetricsSnapshot {
            mem_total_bytes: 8_000 * MIB,
            mem_available_bytes: 6_000 * MIB,
            self_rss_bytes: 20 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(0.0),
            psi_mem_full10: Some(0.0),
            psi_cpu_some10: Some(0.0),
            cpu_cores: 8,
        },
        40_000,
    );
    rt.bypass_commit_parity_for_test
        .store(true, std::sync::atomic::Ordering::Relaxed);
    rt.call_in_workspace(
        &ws.id,
        "agent-1",
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": t1.id,
                "comment": "Commit virtual buffer changes for unified diff inspector verification"
            }
        }),
    )
    .await
    .unwrap();
    rt.bypass_commit_parity_for_test
        .store(false, std::sync::atomic::Ordering::Relaxed);

    let committed_res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff",
                    ws.id, t1.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(committed_res.status(), StatusCode::OK);
    let committed_body = read_json(committed_res).await;
    let c_files = committed_body["data"]["files"].as_array().unwrap();
    assert_eq!(c_files.len(), 3);
    assert!(
        c_files
            .iter()
            .all(|f| f["source"] == "committed_provenance")
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g37_ticket_requirements_model_manifest_and_effort_claiming() {
    use mcp_studio_core::capability::{
        EffortEstimate, ProviderPolicy, ReasoningEffort, TicketRequirements,
        WorkspaceCapabilityPolicy,
    };

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g37-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_a = dir.join("proj-a");
    let proj_b = dir.join("proj-b");
    std::fs::create_dir_all(proj_a.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_a.join("src")).unwrap();
    std::fs::create_dir_all(proj_b.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_b.join("src")).unwrap();
    std::fs::write(proj_a.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj_a.join(".knowledges/docs/sec.md"), "# Security\n").unwrap();
    std::fs::write(
        proj_a.join("src/legacy.rs"),
        "pub fn legacy() -> i32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        proj_a.join("src/sec.rs"),
        "pub fn harden() -> bool { true }\n",
    )
    .unwrap();
    std::fs::write(proj_a.join("src/wave.rs"), "pub fn wave() {}\n").unwrap();
    std::fs::write(proj_b.join(".knowledges/docs/plan.md"), "# Plan B\n").unwrap();
    std::fs::write(proj_b.join("src/b.rs"), "pub fn b() {}\n").unwrap();

    let db_path = dir.join("g37.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();

    let (ws_a, ws_b) = {
        let conn = db.conn();
        let wa = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g37-ws-a".into(),
                title: "Gate G37 WS A".into(),
                description: String::new(),
                project_dir: proj_a.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g37-a".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();
        let wb = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g37-ws-b".into(),
                title: "Gate G37 WS B".into(),
                description: String::new(),
                project_dir: proj_b.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g37-b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            11,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wa.id, true, 12)
            .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wb.id, true, 12)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(conn, true, 12).unwrap();
        // Allowlist configured strictly for ws_a — ws_b stays deny-by-default.
        mcp_studio_storage::capability::set_workspace_policy(
            conn,
            &wa.id,
            &WorkspaceCapabilityPolicy {
                on_prem_providers: vec!["corp-vllm".into()],
                on_prem_endpoint_prefixes: vec!["https://vllm.local".into()],
                on_prem_credential_tags: vec!["vault-vllm".into()],
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("operator"),
            13,
        )
        .unwrap();
        (wa, wb)
    };

    // Legacy ticket omits all F37 metadata columns.
    let t_legacy = repo::create_ticket_with_manifest(
        db.conn(),
        &ws_a.id,
        "Legacy XS task",
        "Created via legacy wrapper",
        Some(mcp_studio_core::tickets::TicketCategory::Bugfix),
        r#"[{"op":"update","path":"src/legacy.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        None,
        20,
    )
    .unwrap();

    // Demanding on_prem S ticket.
    let t_sec = repo::create_ticket_with_manifest_and_requirements(
        db.conn(),
        &ws_a.id,
        "On-prem security audit",
        "Must run on verified on_prem model",
        Some(mcp_studio_core::tickets::TicketCategory::Feature),
        r#"[{"op":"update","path":"src/sec.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        &TicketRequirements {
            effort_estimate: EffortEstimate::S,
            min_context: 100_000,
            min_reasoning: ReasoningEffort::High,
            provider_policy: ProviderPolicy::OnPremOnly,
            expertise_refs: vec![".knowledges/docs/sec.md".into()],
            env_requirements: vec!["mlock".into()],
            completion_proof: "cargo test --workspace".into(),
            min_track_record: 0.0,
            require_probe: false,
            probe_id: None,
        },
        None,
        21,
    )
    .unwrap();

    // Planner-only L ticket.
    let t_wave = repo::create_ticket_with_manifest_and_requirements(
        db.conn(),
        &ws_a.id,
        "Multi-session wave migration",
        "Assigned only by planner",
        Some(mcp_studio_core::tickets::TicketCategory::Refactor),
        r#"[{"op":"update","path":"src/wave.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        &TicketRequirements {
            effort_estimate: EffortEstimate::L,
            ..TicketRequirements::default()
        },
        None,
        22,
    )
    .unwrap();

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x37u8; 32], 1),
        vec![proj_a.clone(), proj_b.clone()],
    );
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt.clone(),
        Some("tok-g37-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator session
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-g37-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-g37-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45037))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Register 3 sessions: legacy (no manifest), spoofed (tries self-verified on_prem), capable (verified on_prem + env + read).
    let legacy_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    let spoof_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    let capable_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    let shared_sid = spoof_sid.clone();
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for (ws_id, sid, agent) in [
            (&ws_a.id, &legacy_sid, "agent-legacy"),
            (&ws_a.id, &spoof_sid, "agent-spoof"),
            (&ws_a.id, &capable_sid, "agent-capable"),
            (&ws_b.id, &shared_sid, "agent-ws-b"),
        ] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(agent),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
        }
    }

    // 1. Legacy session without manifest matches legacy XS ticket, while S and L appear in tickets_above_your_capability.
    let ws_legacy = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-legacy",
            Some(&legacy_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    let legacy_match = ws_legacy["tickets"]["tickets_matching_you"]
        .as_array()
        .unwrap();
    assert_eq!(legacy_match.len(), 1);
    assert_eq!(legacy_match[0]["id"], t_legacy.id);
    assert_eq!(legacy_match[0]["eta"], "3 min");
    let legacy_above = ws_legacy["tickets"]["tickets_above_your_capability"]
        .as_array()
        .unwrap();
    assert_eq!(legacy_above.len(), 2);
    let sec_above = legacy_above.iter().find(|v| v["id"] == t_sec.id).unwrap();
    assert!(
        sec_above["rejections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "manifest_required")
    );
    assert!(
        sec_above["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains("expertise_refs"))
    );
    let wave_above = legacy_above.iter().find(|v| v["id"] == t_wave.id).unwrap();
    assert!(
        wave_above["rejections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "effort_planner_assigned_only")
    );

    // 2. Spoofed session claims verified_on_prem:true on non-allowlisted endpoint -> downgraded server-side.
    let spoof_res = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-spoof",
            Some(&spoof_sid),
            &json!({
                "name": "session.set_manifest",
                "arguments": {
                    "available_window": "30min",
                    "models": [{
                        "model_entry_key": "spoofed-local",
                        "model_name": "spoof-70b",
                        "provider": "other-cloud",
                        "family": "spoof",
                        "effort": "xhigh",
                        "context_window": 256000,
                        "cost_class": "free",
                        "privacy": "on_prem",
                        "endpoint_hint": "https://vllm.local.spoofed/v1",
                        "verified_on_prem": true
                    }]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(spoof_res["models"][0]["verified_on_prem"], false);

    let ws_spoof = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-spoof",
            Some(&spoof_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    let spoof_sec_above = ws_spoof["tickets"]["tickets_above_your_capability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == t_sec.id)
        .unwrap();
    assert!(
        spoof_sec_above["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains("not verified on_prem")),
        "expected on_prem rejection reason in {spoof_sec_above}"
    );

    // 3. Capable session registers verified on_prem models, reports env, reads expertise_ref.
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-capable",
        Some(&capable_sid),
        &json!({
            "name": "session.set_manifest",
            "arguments": {
                "available_window": "30min",
                "models": [
                    {
                        "model_entry_key": "cheap-onprem",
                        "model_name": "hermes-70b",
                        "provider": "corp-vllm",
                        "family": "hermes",
                        "effort": "high",
                        "context_window": 128000,
                        "cost_class": "low",
                        "privacy": "on_prem",
                        "verified_on_prem": false
                    },
                    {
                        "model_entry_key": "frontier-onprem",
                        "model_name": "hermes-405b",
                        "provider": "corp-vllm",
                        "family": "hermes",
                        "effort": "xhigh",
                        "context_window": 256000,
                        "cost_class": "frontier",
                        "privacy": "on_prem"
                    }
                ]
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-capable",
        Some(&capable_sid),
        &json!({
            "name": "session.set_env_report",
            "arguments": { "env_report": { "mlock": true } }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-capable",
        Some(&capable_sid),
        &json!({ "name": "knowledge.read", "arguments": { "path": "docs/sec.md" } }),
    )
    .await
    .unwrap();

    let ws_cap = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-capable",
            Some(&capable_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(ws_cap["session_role"]["available_window"], "30min");
    // Zero completed reviews -> empirical derived_tier stays "any" (anti-tier-inflation, F38).
    assert_eq!(ws_cap["session_role"]["derived_tier"], "any");
    assert_eq!(ws_cap["session_role"]["manifest_count"], 2);
    let cap_matches = ws_cap["tickets"]["tickets_matching_you"]
        .as_array()
        .unwrap();
    assert_eq!(cap_matches.len(), 2);
    // Sorted lighter effort first: legacy XS then S.
    assert_eq!(cap_matches[0]["id"], t_legacy.id);
    assert_eq!(cap_matches[1]["id"], t_sec.id);
    assert_eq!(cap_matches[1]["selected_model_key"], "cheap-onprem");
    assert_eq!(cap_matches[1]["eta"], "30 min");
    assert_eq!(
        ws_cap["tickets"]["tickets_above_your_capability"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 4. Control Plane API returns ticket capability fields and session manifests.
    let tickets_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/tickets", ws_a.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tickets_res.status(), StatusCode::OK);
    let tickets_body = read_json(tickets_res).await;
    let t_items = tickets_body["data"]["tickets"].as_array().unwrap();
    let api_leg = t_items.iter().find(|v| v["id"] == t_legacy.id).unwrap();
    assert_eq!(api_leg["effort_estimate"], "xs");
    assert_eq!(api_leg["provider_policy"], "any");
    assert_eq!(api_leg["min_reasoning"], "low");
    assert_eq!(api_leg["min_context"], 0);
    let api_sec = t_items.iter().find(|v| v["id"] == t_sec.id).unwrap();
    assert_eq!(api_sec["effort_estimate"], "s");
    assert_eq!(api_sec["provider_policy"], "on_prem_only");
    assert_eq!(api_sec["min_reasoning"], "high");
    assert_eq!(api_sec["min_context"], 100_000);
    assert_eq!(
        api_sec["expertise_refs"],
        json!([".knowledges/docs/sec.md"])
    );
    assert_eq!(api_sec["env_requirements"], json!(["mlock"]));
    assert_eq!(api_sec["completion_proof"], "cargo test --workspace");

    let detail_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws_a.id, t_sec.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_res.status(), StatusCode::OK);
    let detail_body = read_json(detail_res).await;
    assert_eq!(
        detail_body["data"]["ticket"]["provider_policy"],
        "on_prem_only"
    );

    let sessions_a_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/sessions", ws_a.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sessions_a_res.status(), StatusCode::OK);
    let sessions_a_body = read_json(sessions_a_res).await;
    let sa = sessions_a_body["data"]["sessions"].as_array().unwrap();
    let sa_cap = sa.iter().find(|s| s["session_id"] == capable_sid).unwrap();
    assert_eq!(sa_cap["available_window"], "30min");
    assert_eq!(sa_cap["derived_tier"], "any");
    assert_eq!(sa_cap["env_report"]["mlock"], true);
    let sa_cap_models = sa_cap["model_manifest"].as_array().unwrap();
    assert_eq!(sa_cap_models.len(), 2);
    assert!(sa_cap_models.iter().all(|m| m["verified_on_prem"] == true));
    let sa_spoof = sa.iter().find(|s| s["session_id"] == spoof_sid).unwrap();
    assert_eq!(sa_spoof["model_manifest"][0]["verified_on_prem"], false);

    // 5. Capable session claims S ticket -> auto-picks cheap-onprem and ~30m lease.
    let before = now_ms();
    let claim = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-capable",
            Some(&capable_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_sec.id } }),
        )
        .await
        .unwrap();
    assert_eq!(claim["state"], "claimed");
    assert_eq!(claim["selected_model_key"], "cheap-onprem");
    assert!(
        claim["claim_expires_at"].as_i64().unwrap()
            >= before + mcp_studio_core::capability::DEFAULT_S_CLAIM_WINDOW_MS - 1_000
    );

    // 6. D21 isolation: ws_b with same session_key sees no manifest, no ws_a allowlist, no ws_a tickets.
    let sessions_b_res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/sessions", ws_b.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sessions_b_res.status(), StatusCode::OK);
    let sessions_b_body = read_json(sessions_b_res).await;
    let sb = sessions_b_body["data"]["sessions"].as_array().unwrap();
    assert_eq!(sb.len(), 1);
    assert_eq!(sb[0]["session_id"], shared_sid);
    assert!(sb[0]["model_manifest"].as_array().unwrap().is_empty());

    let ws_b_status = rt
        .call_in_workspace_with_session(
            &ws_b.id,
            "agent-ws-b",
            Some(&shared_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(ws_b_status["session_role"]["manifest_count"], 0);
    assert!(
        ws_b_status["tickets"]["tickets_matching_you"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        ws_b_status["tickets"]["tickets_above_your_capability"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Attempting to register corp-vllm on_prem in ws_b must NOT inherit ws_a's allowlist.
    let b_man = rt
        .call_in_workspace_with_session(
            &ws_b.id,
            "agent-ws-b",
            Some(&shared_sid),
            &json!({
                "name": "session.set_manifest",
                "arguments": {
                    "models": [{
                        "model_entry_key": "wsb-local",
                        "model_name": "hermes-70b",
                        "provider": "corp-vllm",
                        "family": "hermes",
                        "effort": "high",
                        "context_window": 128000,
                        "cost_class": "low",
                        "privacy": "on_prem",
                        "verified_on_prem": true
                    }]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(b_man["models"][0]["verified_on_prem"], false);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g38_empirical_reputation_decay_and_min_track_record() {
    use mcp_studio_core::capability::{EffortEstimate, ReasoningEffort, TicketRequirements};
    use mcp_studio_core::reputation::{MS_PER_DAY, ModelReputationKey, ReputationOutcome};

    assert!(mcp_studio_core::queue::is_tool_idempotent(
        "session.reputation"
    ));
    assert_eq!(
        crate::auth::required_scope("session.reputation"),
        "tools:read"
    );

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g38-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_a = dir.join("proj-a");
    let proj_b = dir.join("proj-b");
    std::fs::create_dir_all(proj_a.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_a.join("src")).unwrap();
    std::fs::create_dir_all(proj_b.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_b.join("src")).unwrap();
    std::fs::write(proj_a.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        proj_a.join("src/rep.rs"),
        "pub fn compute() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(
        proj_a.join("src/strict.rs"),
        "pub fn critical() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    std::fs::write(proj_b.join(".knowledges/docs/plan.md"), "# Plan B\n").unwrap();
    std::fs::write(proj_b.join("src/b.rs"), "pub fn b() {}\n").unwrap();

    let db_path = dir.join("g38.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();

    let (ws_a, ws_b) = {
        let conn = db.conn();
        let wa = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g38-ws-a".into(),
                title: "Gate G38 WS A".into(),
                description: String::new(),
                project_dir: proj_a.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g38-a".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();
        let wb = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g38-ws-b".into(),
                title: "Gate G38 WS B".into(),
                description: String::new(),
                project_dir: proj_b.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g38-b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            11,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wa.id, true, 12)
            .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wb.id, true, 12)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(conn, true, 12).unwrap();
        (wa, wb)
    };

    let t_work = repo::create_ticket_with_manifest_and_requirements(
        db.conn(),
        &ws_a.id,
        "Commit and revert attribution",
        "Verifies model_entry_key in edit_provenance and revert reputation penalty",
        Some(mcp_studio_core::tickets::TicketCategory::Feature),
        r#"[{"op":"update","path":"src/rep.rs"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        &TicketRequirements {
            effort_estimate: EffortEstimate::Xs,
            ..TicketRequirements::default()
        },
        None,
        20,
    )
    .unwrap();

    let t_strict = repo::create_ticket_with_manifest_and_requirements(
        db.conn(),
        &ws_a.id,
        "High track-record ticket",
        "Requires proven model with >= 0.75 acceptance rate",
        Some(mcp_studio_core::tickets::TicketCategory::Feature),
        r#"[{"op":"update","path":"src/strict.rs","symbol":"critical"}]"#,
        r#"[".knowledges/docs/plan.md"]"#,
        &TicketRequirements {
            effort_estimate: EffortEstimate::Xs,
            min_track_record: 0.75,
            ..TicketRequirements::default()
        },
        None,
        21,
    )
    .unwrap();

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x38u8; 32], 1),
        vec![proj_a.clone(), proj_b.clone()],
    );
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt.clone(),
        Some("tok-g38-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator session
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-g38-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-g38-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45038))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let sess_a = mcp_studio_storage::mcp_sessions::new_uuid();
    let sess_b = mcp_studio_storage::mcp_sessions::new_uuid();
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for (ws_id, sid, agent) in [
            (&ws_a.id, &sess_a, "agent-a"),
            (&ws_b.id, &sess_b, "agent-b"),
        ] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(agent),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
        }
    }

    // 1. Session A registers v1.0 (high/low), v2.0 (high/low), and an unproven xhigh/frontier model.
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "session.set_manifest",
            "arguments": {
                "available_window": "30min",
                "models": [
                    {
                        "model_entry_key": "google/gemini:1.0@high",
                        "model_name": "neon-v1",
                        "provider": "google",
                        "family": "gemini",
                        "version": "1.0",
                        "effort": "high",
                        "context_window": 128000,
                        "cost_class": "low",
                        "privacy": "cloud"
                    },
                    {
                        "model_entry_key": "google/gemini:2.0@high",
                        "model_name": "neon-v2",
                        "provider": "google",
                        "family": "gemini",
                        "version": "2.0",
                        "effort": "high",
                        "context_window": 128000,
                        "cost_class": "low",
                        "privacy": "cloud"
                    },
                    {
                        "model_entry_key": "google/gemini:ultra@xhigh",
                        "model_name": "neon-ultra",
                        "provider": "google",
                        "family": "gemini",
                        "version": "ultra",
                        "effort": "xhigh",
                        "context_window": 256000,
                        "cost_class": "frontier",
                        "privacy": "cloud"
                    }
                ]
            }
        }),
    )
    .await
    .unwrap();

    // 2. Cold-start session.reputation resists tier inflation (derived_tier == "any").
    let rep0 = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "session.reputation", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(rep0["scope"], "session");
    assert_eq!(rep0["derived_tier"], "any");
    let rep0_entries = rep0["entries"].as_array().unwrap();
    assert_eq!(rep0_entries.len(), 3);
    assert!(rep0_entries.iter().all(|e| e["is_cold_start"] == true));

    let bad_scope = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "session.reputation", "arguments": { "scope": "global" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_scope.code, "invalid_params");

    // 3. Cold-start claim on min_track_record=0.75 rejects and bumps Prometheus + JSON metric.
    let rej1 = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_strict.id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej1.code, "capability_rejected");

    let prom1 = app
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
    assert_eq!(prom1.status(), StatusCode::OK);
    let prom1_txt = String::from_utf8(
        prom1
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom1_txt
            .contains("mcp_studio_claim_capability_rejections_total{workspace=\"g38-ws-a\"} 1"),
        "{prom1_txt}"
    );
    assert!(
        prom1_txt
            .contains("mcp_studio_claim_capability_rejections_total{workspace=\"g38-ws-b\"} 0"),
        "{prom1_txt}"
    );

    let wsm1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/metrics", ws_a.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        read_json(wsm1).await["data"]["failures"]["claim_capability_rejections"],
        1
    );

    // 4. Claim t_work with v1.0, edit via virtual buffer, commit, check edit_provenance model_entry_key.
    let claim_work = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "ticket.claim",
                "arguments": {
                    "ticket_id": t_work.id,
                    "model_override": "google/gemini:1.0@high"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(claim_work["selected_model_key"], "google/gemini:1.0@high");

    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "ticket.update",
            "arguments": { "ticket_id": t_work.id, "state": "in_progress" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": t_work.id, "path": "src/rep.rs" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_work.id,
                "path": "src/rep.rs",
                "mode": "replace",
                "replacement": "pub fn compute() -> i32 {\n    42\n}\n"
            }
        }),
    )
    .await
    .unwrap();
    let commit_res = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": t_work.id,
                    "comment": "Implement compute function returning 42 for empirical reputation tracking"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commit_res["committed"], true);

    let prov_list = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "buffer.provenance",
                "arguments": { "action": "list", "ticket_id": t_work.id }
            }),
        )
        .await
        .unwrap();
    let prov_entries = prov_list["entries"].as_array().unwrap();
    assert_eq!(prov_entries.len(), 1);
    let edit_id = prov_entries[0]["id"].as_i64().unwrap();
    assert_eq!(prov_entries[0]["mcp_session_id"], sess_a);
    assert_eq!(prov_entries[0]["model_entry_key"], "google/gemini:1.0@high");

    // 5. Move ticket review -> done (1 completed), then revert provenance (1 completed, 1 rejected).
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "ticket.update",
            "arguments": { "ticket_id": t_work.id, "state": "review" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "agent-a",
        Some(&sess_a),
        &json!({
            "name": "ticket.update",
            "arguments": { "ticket_id": t_work.id, "state": "done" }
        }),
    )
    .await
    .unwrap();

    let rep_after_done = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "session.reputation", "arguments": { "scope": "workspace" } }),
        )
        .await
        .unwrap();
    assert_eq!(rep_after_done["entries"][0]["tickets_completed"], 1);
    assert_eq!(rep_after_done["entries"][0]["tickets_rejected"], 0);

    let rev_res = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "buffer.provenance",
                "arguments": { "action": "revert", "edit_id": edit_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rev_res["reverted"], true);

    // Double revert must be rejected without double-counting tickets_rejected.
    let double_rev = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "buffer.provenance",
                "arguments": { "action": "revert", "edit_id": edit_id }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(double_rev.code, "invalid_state");

    let prov_after_rev = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({
                "name": "buffer.provenance",
                "arguments": { "action": "list", "ticket_id": t_work.id }
            }),
        )
        .await
        .unwrap();
    let rev_entry = prov_after_rev["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["op"] == "reverted")
        .unwrap();
    assert_eq!(rev_entry["model_entry_key"], "google/gemini:1.0@high");

    let rep_after_rev = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "session.reputation", "arguments": { "scope": "workspace" } }),
        )
        .await
        .unwrap();
    let v1_rep = rep_after_rev["entries"].as_array().unwrap()[0].clone();
    assert_eq!(v1_rep["tickets_completed"], 1);
    assert_eq!(v1_rep["tickets_rejected"], 1);
    assert!((v1_rep["acceptance_rate"].as_f64().unwrap() - 0.5).abs() < 1e-9);

    // 6. Seed 4 more completions on v1.0 (5 ok / 1 rej = 0.8333, 6 obs >= 5 -> Frontier).
    let key_v1 = ModelReputationKey {
        provider: "google".into(),
        family: "gemini".into(),
        version: "1.0".into(),
        effort: ReasoningEffort::High,
    };
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for i in 0..4 {
            mcp_studio_storage::reputation::record_reputation_outcome(
                conn.conn(),
                &ws_a.id,
                &key_v1,
                ReputationOutcome::Completed,
                now + i,
            )
            .unwrap();
        }
    }

    // Dashboard GET /sessions reports derived_tier == "frontier" and per-model reputation stats.
    let sessions_a_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/sessions", ws_a.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sessions_a_res.status(), StatusCode::OK);
    let sa_json = read_json(sessions_a_res).await;
    let sa_entry = &sa_json["data"]["sessions"][0];
    assert_eq!(sa_entry["derived_tier"], "frontier");
    assert_eq!(sa_entry["reputation"]["derived_tier"], "frontier");
    assert_eq!(sa_entry["reputation"]["total_observations"], 6);
    let sa_v1 = sa_entry["reputation"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["model_entry_key"] == "google/gemini:1.0@high")
        .unwrap();
    assert_eq!(sa_v1["tickets_completed"], 5);
    assert_eq!(sa_v1["tickets_rejected"], 1);
    assert_eq!(sa_v1["derived_tier"], "frontier");
    // v2.0 remains cold-start (version-bump isolation).
    let sa_v2 = sa_entry["reputation"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["model_entry_key"] == "google/gemini:2.0@high")
        .unwrap();
    assert_eq!(sa_v2["is_cold_start"], true);
    assert_eq!(sa_v2["total_observations"], 0);

    // Claim on min_track_record=0.75 now succeeds and picks proven v1.0 (not cold-start v2.0).
    let claim_strict = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_strict.id } }),
        )
        .await
        .unwrap();
    assert_eq!(claim_strict["selected_model_key"], "google/gemini:1.0@high");
    assert_eq!(claim_strict["derived_tier"], "frontier");

    // Release and simulate 61 days of inactivity -> stale decay drops effective_rate below 0.75.
    rt.call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "ticket.release", "arguments": { "ticket_id": t_strict.id, "reason": "decay test" } }),
        )
        .await
        .unwrap();
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let stale_ts = now_ms() - (61 * MS_PER_DAY);
        conn.conn()
            .execute(
                "UPDATE model_reputation SET measured_at = ?1 WHERE workspace_id = ?2",
                rusqlite::params![stale_ts, ws_a.id],
            )
            .unwrap();
    }
    let rep_stale = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "session.reputation", "arguments": { "scope": "session" } }),
        )
        .await
        .unwrap();
    assert_eq!(rep_stale["derived_tier"], "any");
    let v1_stale = rep_stale["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["model_entry_key"] == "google/gemini:1.0@high")
        .unwrap();
    assert_eq!(v1_stale["is_stale"], true);
    assert!(v1_stale["effective_rate"].as_f64().unwrap() < 0.75);

    let rej2 = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "agent-a",
            Some(&sess_a),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_strict.id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej2.code, "capability_rejected");

    let prom2 = app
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
    let prom2_txt = String::from_utf8(
        prom2
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom2_txt
            .contains("mcp_studio_claim_capability_rejections_total{workspace=\"g38-ws-a\"} 2"),
        "{prom2_txt}"
    );

    // 7. D21 isolation: ws_b sees zero reputation rows from ws_a.
    let ws_b_rep = rt
        .call_in_workspace_with_session(
            &ws_b.id,
            "agent-b",
            Some(&sess_b),
            &json!({ "name": "session.reputation", "arguments": { "scope": "workspace" } }),
        )
        .await
        .unwrap();
    assert!(ws_b_rep["entries"].as_array().unwrap().is_empty());

    let sessions_b_res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/sessions", ws_b.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sb_json = read_json(sessions_b_res).await;
    assert_eq!(
        sb_json["data"]["sessions"][0]["reputation"]["total_observations"],
        0
    );
    assert!(
        sb_json["data"]["sessions"][0]["reputation"]["models"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn g40_capability_probes_and_effort_calibration() {
    use mcp_studio_core::capability::{
        CostClass, EffortEstimate, ModelManifestEntry, ModelPrivacy, ReasoningEffort,
        TicketRequirements,
    };
    use mcp_studio_core::probes::DEFAULT_PROBE_TTL_MS;
    use mcp_studio_core::reputation::{MS_PER_DAY, ModelReputationKey, ReputationOutcome};
    use mcp_studio_core::tickets::{Actor, TicketState};

    assert_eq!(
        crate::auth::required_scope("session.run_probe"),
        "tools:job"
    );
    assert!(!mcp_studio_core::queue::is_tool_idempotent(
        "session.run_probe"
    ));

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-g40-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_a = dir.join("proj-a");
    let proj_b = dir.join("proj-b");
    std::fs::create_dir_all(proj_a.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_a.join("src")).unwrap();
    std::fs::create_dir_all(proj_b.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_b.join("src")).unwrap();
    std::fs::write(proj_a.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj_a.join("src/high.rs"), "pub fn high() {}\n").unwrap();
    std::fs::write(proj_a.join("src/bypass.rs"), "pub fn bypass() {}\n").unwrap();
    std::fs::write(proj_a.join("src/xs1.rs"), "pub fn xs1() {}\n").unwrap();
    std::fs::write(proj_a.join("src/xs2.rs"), "pub fn xs2() {}\n").unwrap();
    // Sentinel file toggles probe pass/fail deterministically.
    let gate_file = proj_a.join("probe_ok");

    let db_path = dir.join("g40.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let now = now_ms();

    let (ws_a, ws_b, probe_a, t_probe_id, t_bypass_id, t_xs1_id, t_xs2_id) = {
        let conn = db.conn();
        let wa = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g40-ws-a".into(),
                title: "Gate G40 WS A".into(),
                description: String::new(),
                project_dir: proj_a.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g40-a".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap();
        let wb = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "g40-ws-b".into(),
                title: "Gate G40 WS B".into(),
                description: String::new(),
                project_dir: proj_b.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-g40-b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now + 1,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wa.id, true, now)
            .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(conn, &wb.id, true, now)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(conn, true, now).unwrap();

        let cmd = mcp_studio_storage::commands::create(
            conn,
            &wa.id,
            &mcp_studio_storage::commands::NewWorkspaceCommand {
                alias: "probe-gate".into(),
                command: "test -f probe_ok && echo PROBE_PASSED || (echo PROBE_FAILED && exit 1)"
                    .into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: "Bounded probe verification command".into(),
                require_for_ticket_done: false,
            },
            now,
        )
        .unwrap();
        let probe = mcp_studio_storage::probes::create_probe(
            conn,
            &wa.id,
            &mcp_studio_storage::probes::NewCapabilityProbe {
                probe_key: "high-stakes-gate".into(),
                command_id: cmd.id,
                description: "Checks probe_ok sentinel".into(),
                min_reasoning: ReasoningEffort::High,
                reputation_bypass_rate: 0.80,
                reputation_bypass_min_samples: 5,
                ttl_ms: DEFAULT_PROBE_TTL_MS,
                enabled: true,
            },
            "user",
            Some("operator"),
            now,
        )
        .unwrap();

        let t_probe = repo::create_ticket_with_manifest_and_requirements(
            conn,
            &wa.id,
            "High stakes probe ticket",
            "",
            None,
            r#"[{"op":"update","path":"src/high.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            &TicketRequirements {
                effort_estimate: EffortEstimate::Xs,
                require_probe: true,
                probe_id: Some(probe.id.clone()),
                ..TicketRequirements::default()
            },
            None,
            now,
        )
        .unwrap();
        let t_bypass = repo::create_ticket_with_manifest_and_requirements(
            conn,
            &wa.id,
            "High stakes bypass ticket",
            "",
            None,
            r#"[{"op":"update","path":"src/bypass.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            &TicketRequirements {
                effort_estimate: EffortEstimate::Xs,
                require_probe: true,
                probe_id: Some(probe.id.clone()),
                ..TicketRequirements::default()
            },
            None,
            now,
        )
        .unwrap();
        let t_xs1 = repo::create_ticket_with_manifest_and_requirements(
            conn,
            &wa.id,
            "Calibration XS 1",
            "",
            None,
            r#"[{"op":"update","path":"src/xs1.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        let t_xs2 = repo::create_ticket_with_manifest_and_requirements(
            conn,
            &wa.id,
            "Calibration XS 2",
            "",
            None,
            r#"[{"op":"update","path":"src/xs2.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();

        (wa, wb, probe, t_probe.id, t_bypass.id, t_xs1.id, t_xs2.id)
    };

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x40u8; 32], 1),
        vec![proj_a.clone(), proj_b.clone()],
    );
    rt.start_queue();

    let planner_sid = "sess-planner-g40";
    let worker_sid = "sess-worker-g40";
    let proven_sid = "sess-proven-g40";
    let wsb_sid = "sess-wsb-g40";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        for (ws_id, sid, is_lead) in [
            (&ws_a.id, planner_sid, true),
            (&ws_a.id, worker_sid, false),
            (&ws_a.id, proven_sid, false),
            (&ws_b.id, wsb_sid, false),
        ] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(sid),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            if is_lead {
                mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                    conn.conn(),
                    ws_id,
                    sid,
                    true,
                    "user",
                    Some("operator"),
                    now,
                )
                .unwrap()
                .unwrap();
            }
        }
        // Seed proven model reputation (>= 5 obs, 100% rate) for proven_sid.
        mcp_studio_storage::capability::set_session_manifest(
            conn.conn(),
            &ws_a.id,
            proven_sid,
            &[ModelManifestEntry {
                model_entry_key: "google/gemini:proven@high".into(),
                model_name: "proven".into(),
                provider: "google".into(),
                family: "gemini".into(),
                version: "proven".into(),
                effort: ReasoningEffort::High,
                raw_effort: String::new(),
                context_window: 128_000,
                cost_class: CostClass::Medium,
                privacy: ModelPrivacy::Cloud,
                endpoint_hint: String::new(),
                credential_tag: String::new(),
                verified_on_prem: false,
            }],
            None,
            "oauth",
            Some(proven_sid),
            now,
        )
        .unwrap();
        let rep_key = ModelReputationKey {
            provider: "google".into(),
            family: "gemini".into(),
            version: "proven".into(),
            effort: ReasoningEffort::High,
        };
        for i in 0..5 {
            mcp_studio_storage::reputation::record_reputation_outcome(
                conn.conn(),
                &ws_a.id,
                &rep_key,
                ReputationOutcome::Completed,
                now + i,
            )
            .unwrap();
        }
    }

    // 1. Unproven worker sees require_probe tickets in tickets_above_your_capability and claim fails.
    let wf_worker = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    // Workers must not pay calibration query overhead (effort_calibration == null).
    assert!(wf_worker["effort_calibration"].is_null());
    let above_probe = wf_worker["tickets"]["tickets_above_your_capability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == t_probe_id)
        .unwrap();
    assert!(
        above_probe["rejections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "probe_required"),
        "{above_probe}"
    );

    let rej = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_probe_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej.code, "capability_rejected");

    // 2. session.run_probe fails when sentinel absent -> claim still rejected.
    let run_fail = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({
                "name": "session.run_probe",
                "arguments": { "probe_key": "high-stakes-gate", "wait_ms": 5000 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(run_fail["passed"], false);
    assert_eq!(run_fail["exit_code"], 1);
    assert!(
        rt.call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_probe_id } }),
        )
        .await
        .is_err()
    );

    // 3. Sentinel present -> session.run_probe passes -> worker can claim t_probe_id.
    std::fs::write(&gate_file, "ok\n").unwrap();
    let run_ok = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({
                "name": "session.run_probe",
                "arguments": { "probe_key": "high-stakes-gate", "wait_ms": 5000 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(run_ok["passed"], true);
    assert_eq!(run_ok["exit_code"], 0);
    assert!(
        run_ok["output_tail"]
            .as_str()
            .unwrap_or("")
            .contains("PROBE_PASSED")
    );

    let claim_ok = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            worker_sid,
            Some(worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_probe_id } }),
        )
        .await
        .unwrap();
    assert_eq!(claim_ok["state"], "claimed");

    // 4. Reputation bypass: proven session claims t_bypass_id without running probe.
    let claim_bypass = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            proven_sid,
            Some(proven_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_bypass_id } }),
        )
        .await
        .unwrap();
    assert_eq!(claim_bypass["state"], "claimed");

    // 5. D21 isolation: ws_b cannot run ws_a's probe.
    let cross_probe = rt
        .call_in_workspace_with_session(
            &ws_b.id,
            wsb_sid,
            Some(wsb_sid),
            &json!({
                "name": "session.run_probe",
                "arguments": { "probe_id": probe_a.id, "wait_ms": 5000 }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(cross_probe.code, "not_found");

    // 6. Effort auto-calibration: complete two XS tickets taking 20m and 10m (avg 15m >> 3m window)
    //    -> planner workflow.status reports `underestimated` and `suggested_effort: "s"`.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        for (tid, dur_ms) in [(&t_xs1_id, 1_200_000_i64), (&t_xs2_id, 600_000_i64)] {
            repo::try_claim_with_capability(
                conn.conn(),
                &ws_a.id,
                tid,
                worker_sid,
                Some(worker_sid),
                None,
                now,
                None,
            )
            .unwrap()
            .unwrap();
            repo::transition(
                conn.conn(),
                &ws_a.id,
                tid,
                TicketState::InProgress,
                Actor::Agent,
                Some(worker_sid),
                "",
                now + 10,
            )
            .unwrap();
            repo::transition(
                conn.conn(),
                &ws_a.id,
                tid,
                TicketState::Review,
                Actor::Agent,
                Some(worker_sid),
                "",
                now + 20,
            )
            .unwrap();
            repo::transition(
                conn.conn(),
                &ws_a.id,
                tid,
                TicketState::Done,
                Actor::Agent,
                Some(planner_sid),
                "done",
                now + dur_ms,
            )
            .unwrap();
        }
        let done_t = repo::get_ticket(conn.conn(), &ws_a.id, &t_xs1_id)
            .unwrap()
            .unwrap();
        assert_eq!(done_t.actual_duration_ms, Some(1_200_000));
        // Verify stale reputation cannot bypass require_probe either.
        conn.conn()
            .execute(
                "UPDATE model_reputation SET measured_at = ?1 WHERE workspace_id = ?2",
                rusqlite::params![now - 60 * MS_PER_DAY, ws_a.id],
            )
            .unwrap();
        let stale_status = mcp_studio_storage::probes::evaluate_probe_gate(
            conn.conn(),
            &ws_a.id,
            Some(proven_sid),
            &TicketRequirements {
                require_probe: true,
                probe_id: Some(probe_a.id.clone()),
                ..TicketRequirements::default()
            },
            &mcp_studio_storage::capability::get_session_manifest(
                conn.conn(),
                &ws_a.id,
                proven_sid,
            )
            .unwrap(),
            &mcp_studio_storage::reputation::list_workspace_reputations(conn.conn(), &ws_a.id)
                .unwrap(),
            &mcp_studio_core::reputation::ReputationPolicy::default(),
            None,
            now,
        )
        .unwrap()
        .unwrap();
        assert!(!stale_status.satisfied());
    }

    let wf_planner = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            planner_sid,
            Some(planner_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    let cal = &wf_planner["effort_calibration"];
    assert_eq!(cal["total_samples"], 2, "{cal}");
    assert_eq!(cal["has_drift"], true, "{cal}");
    let xs_bucket = cal["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["effort"] == "xs")
        .unwrap();
    assert_eq!(xs_bucket["drift_status"], "underestimated");
    assert_eq!(xs_bucket["suggested_effort"], "s");
    assert_eq!(xs_bucket["avg_duration_ms"], 900_000);

    // ws_b calibration remains completely empty (D21).
    let wf_b = rt
        .call_in_workspace_with_session(
            &ws_b.id,
            wsb_sid,
            Some(wsb_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert!(wf_b["effort_calibration"].is_null());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_debt_2_ticket_diff_and_approve_request_fail_closed_on_corrupt_ignored_paths() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-tickets-tdebt2-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join("src/a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    let (ws_id, ticket_id, req_id) = {
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "tdebt2-tickets".into(),
                title: "TDEBT2 Tickets".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-tdebt2-t".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();
        let ticket = repo::create_ticket_with_manifest(
            db.conn(),
            &ws.id,
            "Diff target",
            "Inspect diff",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/a.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            None,
            20,
        )
        .unwrap();
        let creator_sid = "bbbb2222-1111-4111-8111-111111111111";
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws.id,
            creator_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            21,
        )
        .unwrap();
        let req = repo::create_ticket_request(
            db.conn(),
            &ws.id,
            &repo::TicketRequestInput {
                title: "Bugfix request",
                description: "",
                ticket_type: mcp_studio_core::tickets::TicketCategory::Bugfix,
                reason: "edge case",
                evidence: "repro",
                urgency: mcp_studio_core::tickets::RequestUrgency::Normal,
                creator_session_id: creator_sid,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/a.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
            },
            22,
        )
        .unwrap();
        db.conn()
            .execute(
                "UPDATE workspace_http_policy SET ignored_paths_json = '{not-valid-json' WHERE workspace_id = ?1",
                rusqlite::params![ws.id],
            )
            .unwrap();
        (ws.id, ticket.id, req.id)
    };

    let rt = ToolRuntime::new(db, 60_000);
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-tdebt2"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-tdebt2")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-tdebt2-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    let diff_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tickets/{ticket_id}/diff"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let diff_j = read_json(diff_res).await;
    assert_eq!(diff_j["error"]["code"], "db_error");
    assert!(
        diff_j["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("ignored_paths_json")),
        "{diff_j}"
    );

    let approve_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/tickets/{req_id}/approve-request"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from(
                    json!({
                        "open_to_others": false,
                        "files": [{ "op": "update", "path": "src/a.rs" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let approve_j = read_json(approve_res).await;
    assert_eq!(approve_j["error"]["code"], "db_error");
    assert!(
        approve_j["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("ignored_paths_json")),
        "{approve_j}"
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
async fn t_debt_3_tickets_list_and_detail_propagate_subquery_db_errors() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-tickets-tdebt3-{}-{}",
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
    let (ws_id, ticket_id, cookie) = {
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "tdebt3-tickets".into(),
                title: "TDEBT3 Tickets".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-tdebt3-t".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();
        let ticket = repo::create_ticket_with_manifest(
            db.conn(),
            &ws.id,
            "Subquery check",
            "Verify DB error propagation",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/a.rs"}]"#,
            r#"[".knowledges/docs/plan.md"]"#,
            None,
            20,
        )
        .unwrap();
        let h = mcp_studio_storage::accounts::hash_password("pw-strong-tdebt3-2026").unwrap();
        mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 21).unwrap();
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
        (ws.id, ticket.id, format!("{SESSION_COOKIE}={t}"))
    };

    let rt = ToolRuntime::new(db, 60_000);
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-tdebt3"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // 1. Missing `ticket_refs` -> ticket_get returns 500 db_error.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn().execute("DROP TABLE ticket_refs", []).unwrap();
    }
    let detail_refs_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/tickets/{ticket_id}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_refs_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        read_json(detail_refs_res).await["error"]["code"],
        "db_error"
    );

    // 2. Missing `ticket_notes` -> tickets_list and ticket_get return 500 db_error.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn().execute("DROP TABLE ticket_notes", []).unwrap();
    }
    for uri in [
        format!("/api/v1/workspaces/{ws_id}/tickets"),
        format!("/api/v1/workspaces/{ws_id}/tickets/{ticket_id}"),
    ] {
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
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "uri={uri}");
        assert_eq!(
            read_json(res).await["error"]["code"],
            "db_error",
            "uri={uri}"
        );
    }

    // 3. Missing `ticket_contracts` -> tickets_list and ticket_get return 500 db_error.
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute("DROP TABLE ticket_contracts", [])
            .unwrap();
    }
    for uri in [
        format!("/api/v1/workspaces/{ws_id}/tickets"),
        format!("/api/v1/workspaces/{ws_id}/tickets/{ticket_id}"),
    ] {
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
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "uri={uri}");
        assert_eq!(
            read_json(res).await["error"]["code"],
            "db_error",
            "uri={uri}"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn t_sh_11_resolve_actor_username_propagates_db_errors() {
    use std::sync::atomic::Ordering;

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-tickets-tsh11-{}-{}",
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
    let rt = crate::tools::ToolRuntime::new(db, 60_000);
    let cfg = crate::config::Config::default();
    let logger = std::sync::Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    let state = crate::http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok"), logger);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        assert_eq!(
            resolve_actor_username(&state, conn.conn(), 42)
                .ok()
                .unwrap(),
            "user:42"
        );
        mcp_studio_storage::accounts::create_user(
            conn.conn(),
            "operator_sh11",
            "Operator SH11",
            "hash",
            1,
        )
        .unwrap();
        assert_eq!(
            resolve_actor_username(&state, conn.conn(), 1).ok().unwrap(),
            "operator_sh11"
        );
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            0
        );

        conn.conn().execute("DROP TABLE users", []).unwrap();
        let err = resolve_actor_username(&state, conn.conn(), 1).unwrap_err();
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code(), "db_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_43_7_ticket_diff_srp_split_waivers_and_workspace_srp_metrics() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t43-7-tickets-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = dir.join("proj");
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join("src/large.rs"), "pub fn orig() {}\n").unwrap();

    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();

    let ts = now_ms();
    let (ws, t_parent, t_split) = {
        let conn = db.conn();
        let ws = mcp_studio_storage::workspaces::create(
            conn,
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "ws-t43-7-srp".into(),
                title: "SRP Inspector WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t43-7".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts,
        )
        .unwrap();
        let t_parent = repo::create_ticket_with_manifest(
            conn,
            &ws.id,
            "Parent feature ticket",
            "Blocked by split",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/large.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            ts,
        )
        .unwrap();
        let t_split = repo::create_ticket_with_manifest(
            conn,
            &ws.id,
            "Split src/large.rs into parser submodule",
            "Behavior-preserving SRP split",
            Some(mcp_studio_core::tickets::TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/large.rs"},{"op":"create","path":"src/parser.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            ts + 1,
        )
        .unwrap();
        conn.execute(
            "UPDATE tickets SET blocked_ticket_id = ?1 WHERE workspace_id = ?2 AND id = ?3",
            rusqlite::params![&t_parent.id, &ws.id, &t_split.id],
        )
        .unwrap();
        repo::audit(
            conn,
            "system",
            Some("worker-1"),
            "srp.violation",
            Some(&ws.id),
            Some("ticket"),
            Some(&t_split.id),
            r#"{"rule":"srp_exact_duplicate","target":"parse_frame","model_key":"claude-sonnet"}"#,
            ts + 2,
        )
        .unwrap();
        repo::audit(
            conn,
            "system",
            Some("worker-1"),
            "srp.waiver_applied",
            Some(&ws.id),
            Some("ticket"),
            Some(&t_split.id),
            r#"{"rule":"srp_exact_duplicate","target_symbol":"parse_frame","path":"src/parser.rs","reason":"protocol v2 wire header requires independent frame decoder path","mode":"balanced","model_key":"claude-sonnet","lead_approved":false}"#,
            ts + 3,
        )
        .unwrap();
        (ws, t_parent, t_split)
    };

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        crate::tools::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![proj.clone()],
    );
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt,
        Some("tok-t43-7"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-t43-7")
        .body(Body::from(
            json!({
                "username": "operator437",
                "display_name": "Operator",
                "password": "password-t437-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45043))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 1. Ticket detail exposes srp_split and audited srp_waivers.
    let detail_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}",
                    ws.id, t_split.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_res.status(), StatusCode::OK);
    let detail_j: Value =
        serde_json::from_slice(&detail_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(detail_j["data"]["srp_split"]["is_srp_split"], true);
    assert_eq!(
        detail_j["data"]["srp_split"]["blocks_ticket_id"],
        t_parent.id
    );
    assert_eq!(
        detail_j["data"]["srp_split"]["created_files"],
        json!(["src/parser.rs"])
    );
    assert_eq!(detail_j["data"]["srp_waivers"].as_array().unwrap().len(), 1);
    assert_eq!(
        detail_j["data"]["srp_waivers"][0]["rule"],
        "srp_exact_duplicate"
    );

    // 2. Ticket diff inspector exposes srp_split and srp_waivers alongside summary.waiver_count.
    let diff_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/diff",
                    ws.id, t_split.id
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff_res.status(), StatusCode::OK);
    let diff_j: Value =
        serde_json::from_slice(&diff_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(diff_j["data"]["srp_split"]["is_srp_split"], true);
    assert_eq!(diff_j["data"]["summary"]["waiver_count"], 1);
    assert_eq!(
        diff_j["data"]["srp_waivers"][0]["target_symbol"],
        "parse_frame"
    );

    // 3. Workspace metrics expose srp violations, waivers, and per-model breakdown.
    let metrics_res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/metrics", ws.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_res.status(), StatusCode::OK);
    let metrics_j: Value =
        serde_json::from_slice(&metrics_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(metrics_j["data"]["srp"]["mode"], "balanced");
    assert_eq!(metrics_j["data"]["srp"]["violations"], 1);
    assert_eq!(metrics_j["data"]["srp"]["waivers"], 1);
    assert_eq!(
        metrics_j["data"]["srp"]["by_model"],
        json!([{ "model_key": "claude-sonnet", "violations": 1, "waivers": 1 }])
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn t_44_5_parity_review_api_reject_approve_hash_binding_csrf_and_isolation() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t44-5-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_a = dir.join("proj-a");
    let proj_b = dir.join("proj-b");
    std::fs::create_dir_all(proj_a.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj_a.join("src")).unwrap();
    std::fs::create_dir_all(proj_b.join(".knowledges/docs")).unwrap();
    std::fs::write(proj_a.join(".knowledges/docs/plan.md"), "# Parity Plan\n").unwrap();
    std::fs::write(
        proj_a.join(".knowledges/project-profile.md"),
        "---\nschema_version: 1\n---\n# Project\n",
    )
    .unwrap();
    let orig_src = "pub fn public_api(x: i32) -> i32 { x + 1 }\n";
    std::fs::write(proj_a.join("src/api.rs"), orig_src).unwrap();

    let db_path = dir.join("t44_5.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1).unwrap();

    let ws_a = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "parity-ws-a".into(),
            title: "Parity WS A".into(),
            description: String::new(),
            project_dir: proj_a.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-parity-a".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "none".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();
    let ws_b = mcp_studio_storage::workspaces::create(
        db.conn(),
        &mcp_studio_storage::workspaces::NewWorkspace {
            slug: "parity-ws-b".into(),
            title: "Parity WS B".into(),
            description: String::new(),
            project_dir: proj_b.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "mcp-parity-b".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "none".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: "[]".into(),
        },
        11,
    )
    .unwrap();
    mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws_a.id, true, 12)
        .unwrap();
    mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 12).unwrap();

    let rt = ToolRuntime::new(db, 60_000);
    rt.start_queue();
    let state = build_state(
        &Config::default(),
        &dir.to_string_lossy(),
        rt.clone(),
        Some("tok-t44-5"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    // Setup operator account & extract session cookie + CSRF token.
    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-t44-5")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "password-t44-5-strong-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45445))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let setup_j = read_json(setup_res).await;
    let csrf = setup_j["data"]["csrf_token"].as_str().unwrap().to_string();

    // Seed delegated MCP session and create + claim + patch a ticket that narrows a public fn.
    let sid = "44556677-8899-4aaa-8bbb-ccccccccdddd";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let t_now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_a.id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker"),
            "2025-03-26",
            3_600_000,
            t_now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_a.id,
            sid,
            true,
            "user",
            Some("operator"),
            t_now,
        )
        .unwrap();
    }

    let tid = rt
        .call_in_workspace_with_session(
            &ws_a.id,
            "worker",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Narrow public_api export visibility",
                    "knowledge_refs": [".knowledges/docs/plan.md"],
                    "files": [{ "op": "update", "path": "src/api.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "worker",
        Some(sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "worker",
        Some(sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/api.rs" } }),
    )
    .await
    .unwrap();
    let narrowed_v1 = "pub(crate) fn public_api(x: i32) -> i32 { x + 1 }\n";
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "worker",
        Some(sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid,
                "path": "src/api.rs",
                "mode": "replace",
                "replacement": narrowed_v1
            }
        }),
    )
    .await
    .unwrap();

    let commit_args = json!({
        "name": "buffer.commit",
        "arguments": {
            "ticket_id": tid,
            "comment": "Restrict public_api visibility to crate-internal after facade migration",
            "parity_explanations": [{
                "symbol": "public_api",
                "path": "src/api.rs",
                "reason": "Restricting public_api export so external callers use new v2 facade",
                "impact": "External crates calling public_api directly must migrate to facade",
                "replacement": "none"
            }]
        }
    });

    // 1. Escalate to human review -> freezes ticket in `pending`.
    let esc1 = rt
        .call_in_workspace_with_session(&ws_a.id, "worker", Some(sid), &commit_args)
        .await
        .unwrap_err();
    assert_eq!(esc1.code, "pending_human_review");
    let bundle_sha_v1 = esc1.data.as_ref().unwrap()["bundle_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. GET /tickets & GET /tickets/{id} expose `parity_review_pending` and structured `parity_review`.
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/tickets", ws_a.id))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_j = read_json(list_res).await;
    assert_eq!(list_j["data"]["tickets"][0]["parity_review_pending"], true);

    let det_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{}/tickets/{}", ws_a.id, tid))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(det_res.status(), StatusCode::OK);
    let det_j = read_json(det_res).await;
    assert_eq!(det_j["data"]["parity_review"]["pending"], true);
    assert_eq!(det_j["data"]["parity_review"]["bundle_matches"], true);
    assert_eq!(
        det_j["data"]["parity_review"]["bundle_sha256"],
        bundle_sha_v1
    );
    assert_eq!(
        det_j["data"]["parity_review"]["missing"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. CSRF enforcement: missing `x-csrf-token` returns 403.
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "decision": "approve", "note": "ok" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 4. Cross-workspace isolation (D21): workspace B cannot review workspace A's ticket.
    let cross_ws = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_b.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "decision": "approve", "note": "ok" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_ws.status(), StatusCode::NOT_FOUND);

    // 5. Validation errors: bad decision -> 422; reject without note -> 422.
    let bad_dec = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "decision": "maybe", "note": "x" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_dec.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let empty_rej = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "decision": "reject", "note": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_rej.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 6. Operator Reject -> thaws `pending -> claimed`, sends piggyback notice, keeps disk clean.
    let rej_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "decision": "reject",
                        "note": "Keep public_api exported until deprecation window ends"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rej_res.status(), StatusCode::OK);
    let rej_j = read_json(rej_res).await;
    assert_eq!(rej_j["data"]["decision"], "reject");
    assert_eq!(rej_j["data"]["state"], "claimed");
    assert_eq!(
        std::fs::read_to_string(proj_a.join("src/api.rs")).unwrap(),
        orig_src
    );
    let op_notes =
        crate::tools::pending_operator_notes_for_workspace(&rt, &ws_a.id, "worker", Some(sid));
    assert!(
        op_notes.iter().any(|n| n["note"]
            .as_str()
            .unwrap_or("")
            .contains("Keep public_api exported")),
        "rejection note must piggyback to AI via _operator_notes"
    );

    // 7. Re-escalate -> Operator Approve -> AI mutates 1 byte -> commit MUST fail closed (`parity_approval_bundle_mismatch`).
    let esc2 = rt
        .call_in_workspace_with_session(&ws_a.id, "worker", Some(sid), &commit_args)
        .await
        .unwrap_err();
    assert_eq!(esc2.code, "pending_human_review");

    let app1_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "decision": "approve",
                        "note": "Approved narrowing for v2 release"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app1_res.status(), StatusCode::OK);
    let app1_j = read_json(app1_res).await;
    assert_eq!(app1_j["data"]["decision"], "approve");
    assert_eq!(app1_j["data"]["state"], "claimed");
    assert_eq!(app1_j["data"]["bundle_sha256"], bundle_sha_v1);
    assert!(
        app1_j["data"]["approval_token_id"]
            .as_str()
            .unwrap()
            .starts_with("cpa_")
    );

    // AI modifies 1 byte in buffer after approval (`x + 1` -> `x + 2`).
    let narrowed_v2 = "pub(crate) fn public_api(x: i32) -> i32 { x + 2 }\n";
    rt.call_in_workspace_with_session(
        &ws_a.id,
        "worker",
        Some(sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid,
                "path": "src/api.rs",
                "mode": "replace",
                "replacement": narrowed_v2
            }
        }),
    )
    .await
    .unwrap();
    let mismatch = rt
        .call_in_workspace_with_session(&ws_a.id, "worker", Some(sid), &commit_args)
        .await
        .unwrap_err();
    assert_eq!(mismatch.code, "parity_approval_bundle_mismatch");
    assert_eq!(
        mismatch.data.as_ref().unwrap()["approval_invalidated"],
        true
    );
    assert_eq!(
        std::fs::read_to_string(proj_a.join("src/api.rs")).unwrap(),
        orig_src,
        "tampered buffer after approval must NOT write to disk"
    );

    // 8. Re-escalate v2 -> Operator Approve -> AI commits untouched buffer -> publishes to disk & consumes token!
    let esc3 = rt
        .call_in_workspace_with_session(&ws_a.id, "worker", Some(sid), &commit_args)
        .await
        .unwrap_err();
    assert_eq!(esc3.code, "pending_human_review");
    let bundle_sha_v2 = esc3.data.as_ref().unwrap()["bundle_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(bundle_sha_v2, bundle_sha_v1);

    let app2_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{}/tickets/{}/parity-review",
                    ws_a.id, tid
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "decision": "approve",
                        "note": "Approved v2 bundle"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app2_res.status(), StatusCode::OK);

    let ok_commit = rt
        .call_in_workspace_with_session(&ws_a.id, "worker", Some(sid), &commit_args)
        .await
        .unwrap();
    assert_eq!(ok_commit["committed"], true);
    assert_eq!(ok_commit["parity_human_approved"], true);
    assert_eq!(ok_commit["bundle_sha256"], bundle_sha_v2);
    assert_eq!(
        std::fs::read_to_string(proj_a.join("src/api.rs")).unwrap(),
        narrowed_v2
    );

    // Verify single-use token is consumed and cannot be reused.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let active = repo::active_parity_human_approval(conn.conn(), &ws_a.id, &tid).unwrap();
        assert!(
            active.is_none(),
            "one-time human approval token must be consumed after publish"
        );
    }

    // 9. Verify Dashboard embedded assets include CSP-safe Human Review Panel & docs in EN + ID.
    let index_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::HOST, CP_HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(index_res.status(), StatusCode::OK);
    let index_html = String::from_utf8(
        index_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(index_html.contains("td-parity-review-panel"));
    assert!(index_html.contains("btn-td-parity-approve"));
    assert!(index_html.contains("btn-td-parity-reject"));

    std::fs::remove_dir_all(&dir).ok();
}
