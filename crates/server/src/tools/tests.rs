use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

const SRC_V1: &str = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
const SRC_INTERNAL_REFACTOR: &str = "pub fn add(x: i32, y: i32) -> i32 { x + y + 1 }";
const SRC_SIGNATURE: &str = "pub fn add(a: i64, b: i64) -> i64 { a + b }";

fn runtime() -> Arc<ToolRuntime> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("mcp-studio-tools-{}-{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000)
        .unwrap();
    mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
    let rt = ToolRuntime::new(db, 30_000);
    rt.start_queue();
    rt
}

async fn call(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> Value {
    call_agent(
        rt,
        "agent-1",
        &json!({ "name": tool, "arguments": arguments }),
    )
    .await
    .expect("tool call")
}

async fn call_err(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> ToolFailure {
    call_agent(
        rt,
        "agent-1",
        &json!({ "name": tool, "arguments": arguments }),
    )
    .await
    .expect_err("tool call must fail")
}

fn seed_test_project_profile(dir: &std::path::Path) {
    crate::knowledges::write_project_profile(dir, &Default::default(), now_ms()).unwrap();
}

fn delegate_test_ticket_session(rt: &Arc<ToolRuntime>, workspace_id: &str) -> String {
    let sid = mcp_studio_storage::mcp_sessions::new_uuid();
    let conn = mcp_studio_core::lock(&rt.db);
    let now = now_ms();
    mcp_studio_storage::mcp_sessions::upsert_session(
        conn.conn(),
        workspace_id,
        &sid,
        mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
        Some("agent-1"),
        "2025-06-18",
        mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
        now,
    )
    .unwrap();
    mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
        conn.conn(),
        workspace_id,
        &sid,
        true,
        "user",
        Some("operator"),
        now,
    )
    .unwrap()
    .unwrap();
    sid
}

async fn new_ticket(rt: &Arc<ToolRuntime>) -> String {
    let sid = delegate_test_ticket_session(rt, DEFAULT_WORKSPACE);
    let created = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "T",
                    "scope": ["src/lib.rs"],
                    "knowledge_refs": [".knowledges/docs/plan.md"]
                }
            }),
        )
        .await
        .expect("ticket.create");
    created["ticket_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn semantic_gate_preserves_version_on_internal_refactor() {
    let rt = runtime();
    let tid = new_ticket(&rt).await;

    let r1 = call(
        &rt,
        "ticket.contract",
        json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_V1 }),
    )
    .await;
    assert_eq!(r1["version_bumped"], json!(true));
    assert_eq!(r1["contract_version"], json!(1));

    // Internal refactor (parameters renamed, body changed) → no bump.
    let r2 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_INTERNAL_REFACTOR }),
        )
        .await;
    assert_eq!(r2["version_bumped"], json!(false));
    assert_eq!(r2["contract_version"], json!(1));

    // Change the public signature → bump.
    let r3 = call(
        &rt,
        "ticket.contract",
        json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_SIGNATURE }),
    )
    .await;
    assert_eq!(r3["version_bumped"], json!(true));
    assert_eq!(r3["contract_version"], json!(2));
}

#[tokio::test]
async fn explicit_path_always_bumps_version() {
    let rt = runtime();
    let tid = new_ticket(&rt).await;
    let _ = call(
        &rt,
        "ticket.contract",
        json!({ "ticket_id": tid, "symbol": "add", "source": SRC_V1 }),
    )
    .await;

    let r = call(
        &rt,
        "ticket.propose_contract_change",
        json!({ "ticket_id": tid, "symbol": "add", "source": SRC_INTERNAL_REFACTOR }),
    )
    .await;
    assert_eq!(r["version_bumped"], json!(true));
    assert_eq!(r["contract_version"], json!(2));
}

#[tokio::test]
async fn contract_source_symbol_not_found_explicit_error() {
    let rt = runtime();
    let tid = new_ticket(&rt).await;
    let err = call_err(
        &rt,
        "ticket.contract",
        json!({ "ticket_id": tid, "symbol": "missing", "source": SRC_V1 }),
    )
    .await;
    assert_eq!(err.code, "symbol_not_found");
}

#[tokio::test]
async fn isolate_two_workspaces_ticket_idempotency_and_metrics() {
    let rt = runtime();
    let base = std::env::temp_dir().join(format!(
        "mcp-studio-iso-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let dir_a = base.join("ws-alpha");
    let dir_b = base.join("ws-beta");
    std::fs::create_dir_all(dir_a.join(".knowledges")).unwrap();
    std::fs::create_dir_all(dir_b.join(".knowledges")).unwrap();
    std::fs::write(dir_a.join(".knowledges/plan.md"), "# Alpha\n").unwrap();
    std::fs::write(dir_b.join(".knowledges/plan.md"), "# Beta\n").unwrap();

    let (ws_a, ws_b) = {
        let db = mcp_studio_core::lock(&rt.db);
        let spec =
            |slug: &str, pdir: &std::path::Path| mcp_studio_storage::workspaces::NewWorkspace {
                slug: slug.into(),
                title: slug.into(),
                description: String::new(),
                project_dir: pdir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: format!("mcp-{slug}"),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            };
        let a = mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-alpha", &dir_a), 100)
            .unwrap();
        let b = mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-beta", &dir_b), 101)
            .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &a.id, true, 100)
            .unwrap();
        seed_test_project_profile(&dir_a);
        seed_test_project_profile(&dir_b);
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        (a.id, b.id)
    };

    let sid_a = delegate_test_ticket_session(&rt, &ws_a);
    let sid_b = delegate_test_ticket_session(&rt, &ws_b);

    // Create a ticket in ws_a with idempotency_key "k1"
    let created_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "agent-1",
            Some(&sid_a),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Alpha Task",
                    "idempotency_key": "k1",
                    "knowledge_refs": [".knowledges/plan.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid_a = created_a["ticket_id"].as_str().unwrap().to_string();

    // The same idempotency key ("k1") in ws_b does NOT collide / does not replay ws_a
    let created_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "agent-1",
            Some(&sid_b),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Beta Task",
                    "idempotency_key": "k1",
                    "knowledge_refs": [".knowledges/plan.md"]
                }
            }),
        )
        .await
        .unwrap();
    assert!(created_b.get("replay").is_none());
    let tid_b = created_b["ticket_id"].as_str().unwrap().to_string();
    assert_ne!(tid_a, tid_b);

    // ticket.list in ws_a only sees ws_a tickets, not ws_b
    let list_a = rt
        .call_in_workspace(
            &ws_a,
            "agent-1",
            &json!({ "name": "ticket.list", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(list_a.as_array().unwrap().len(), 1);
    assert_eq!(list_a[0]["id"], json!(tid_a));

    // An agent in ws_b cannot claim a ticket owned by ws_a
    let claim_cross = rt
        .call_in_workspace(
            &ws_b,
            "agent-2",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_a } }),
        )
        .await;
    assert!(claim_cross.is_err());

    // Metrics isolated per workspace
    let ma = rt.metrics_for(&ws_a);
    let mb = rt.metrics_for(&ws_b);
    assert_eq!(ma.tools_total, 2);
    assert_eq!(ma.tools_succeeded, 2);
    assert_eq!(mb.tools_total, 2);
    assert_eq!(mb.tools_succeeded, 1);
    assert_eq!(mb.tools_failed, 1);
}

#[tokio::test]
async fn tool_policy_rejects_before_queue_per_workspace() {
    let rt = runtime();
    rt.set_tool_policy(
        DEFAULT_WORKSPACE,
        ToolPolicy::with_allowlist(["ticket.list"]),
    );

    let err = rt
        .call(
            "agent-1",
            &json!({ "name": "ticket.create", "arguments": { "title": "Rejected" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "tool_denied");

    let m = rt.metrics_for(DEFAULT_WORKSPACE);
    assert_eq!(m.policy_denied, 1);
    assert_eq!(m.tools_failed, 1);

    // Tools in the allowlist still run
    let ok = rt
        .call(
            "agent-1",
            &json!({ "name": "ticket.list", "arguments": {} }),
        )
        .await;
    assert!(ok.is_ok());
}

#[tokio::test]
async fn a9_background_job_start_wait_heartbeat_cancel_isolation_and_piggyback_notice() {
    let rt = runtime();

    // 0. Forbidden shells & disk-mutating binaries (sh, rm, git) are ALWAYS blocked (D28 / T-9.6).
    for forbidden in ["sh", "/bin/sh", "rm", "git"] {
        let denied = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": { "program": forbidden, "args": [] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied.code, "policy_denied");
    }

    // Allow only `echo` and `sleep` for this workspace; unlisted or path-spoofed binaries stay denied.
    rt.set_job_command_policy(
        DEFAULT_WORKSPACE,
        mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo", "sleep", "sh"]),
    );
    let spoofed = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.start",
                "arguments": { "program": "/bin/echo", "args": ["blocked"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(spoofed.code, "policy_denied");

    // Even when listed in the allowlist, `sh` stays blocked.
    let still_blocked = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.start",
                "arguments": { "program": "sh", "args": ["-c", "echo blocked"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(still_blocked.code, "policy_denied");

    // 1. Start a fast job → returns job_id + poll_after_ms immediately
    let started = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.start",
                "arguments": {
                    "program": "echo",
                    "args": ["done-a9"],
                    "label": "check-a9",
                    "timeout_ms": 10000
                }
            }),
        )
        .await
        .unwrap();
    let jid = started["job_id"].as_str().unwrap().to_string();
    assert_eq!(started["status"], "running");
    assert!(started["poll_after_ms"].as_i64().unwrap() > 0);

    // 2. job.wait wakes when it finishes and includes the output_tail
    let waited = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.wait",
                "arguments": { "job_id": jid, "max_wait_ms": 5000 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(waited["status"], "succeeded");
    assert_eq!(waited["heartbeat"], false);
    assert_eq!(waited["exit_code"], 0);
    assert!(waited["output_tail"].as_str().unwrap().contains("done-a9"));

    // 2b. job.log returns paginated chunks with cursor metadata
    let log_p1 = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.log",
                "arguments": { "job_id": jid, "offset": 0, "limit": 4 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(log_p1["offset"], 0);
    assert_eq!(log_p1["chunk"], "done");
    assert_eq!(log_p1["has_more"], true);
    let log_p2 = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.log",
                "arguments": { "job_id": jid, "offset": log_p1["next_offset"], "limit": 64 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(log_p2["has_more"], false);
    assert_eq!(log_p2["eof"], true);
    assert!(log_p2["chunk"].as_str().unwrap().contains("-a9"));

    // 3. The piggyback completion notice appears in pending_notices_for_workspace (single delivery)
    let notices = pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg");
    assert!(
        notices
            .iter()
            .any(|n| n["kind"] == "job.completed" && n["job_id"] == jid)
    );
    assert!(pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg").is_empty());

    // 4. Workspace isolation: another workspace cannot read a job_id owned by DEFAULT_WORKSPACE
    let cross = rt
        .call_in_workspace(
            "ws-other",
            "agent-bg",
            &json!({ "name": "job.status", "arguments": { "job_id": jid } }),
        )
        .await;
    assert!(cross.is_err());

    // 5. Slow job → a short job.wait returns heartbeat=true → then job.cancel
    let slow = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.start",
                "arguments": {
                    "program": "sleep",
                    "args": ["5"],
                    "label": "slow-verify"
                }
            }),
        )
        .await
        .unwrap();
    let slow_id = slow["job_id"].as_str().unwrap().to_string();

    let hb = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.wait",
                "arguments": { "job_id": slow_id, "max_wait_ms": 80 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(hb["status"], "running");
    assert_eq!(hb["heartbeat"], true);

    rt.call(
        "agent-bg",
        &json!({ "name": "job.cancel", "arguments": { "job_id": slow_id } }),
    )
    .await
    .unwrap();
    let done_cancel = rt
        .call(
            "agent-bg",
            &json!({
                "name": "job.wait",
                "arguments": { "job_id": slow_id, "max_wait_ms": 3000 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(done_cancel["status"], "cancelled");

    // 6. job.list shows both jobs in this workspace
    let listed = rt
        .call("agent-bg", &json!({ "name": "job.list", "arguments": {} }))
        .await
        .unwrap();
    assert_eq!(listed["jobs"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn f9_knowledges_virtual_editor_locks_pending_merge_and_delete_sync() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f9-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/spec.md"), "# Spec\n").unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
    )
    .unwrap();

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f9-ws".into(),
                title: "F9 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f9".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap()
        .id
    };

    seed_test_project_profile(&proj);

    // 1. knowledge.write MUST be rejected without an explicitly delegated session
    let denied_wr = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "knowledge.write",
                "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_wr.code, "knowledge_write_not_delegated");

    let kw_sid = "11111111-2222-3333-4444-555555555555";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            kw_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
    }
    // Session exists but is not yet delegated -> still rejected
    let denied_sess = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "knowledge.write",
                "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_sess.code, "knowledge_write_not_delegated");

    // Grant knowledge.write delegation to the session -> succeeds
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            kw_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }
    let wr = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "knowledge.write",
                "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(wr["path"], ".knowledges/docs/notes.md");
    let rd = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "knowledge.read",
                "arguments": { "path": ".knowledges/docs/notes.md" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rd["content"], "# Notes\n");
    let ls = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "knowledge.list", "arguments": {} }),
        )
        .await
        .unwrap();
    assert!(
        ls["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".knowledges/docs/spec.md")
    );
    assert!(ls.get("knl_view_detected").is_none());
    assert!(ls.get("sync_hint").is_none());

    // 2. ticket.create requires explicit session delegation, then validates knowledge_refs
    let unauth_ticket = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": { "title": "Not delegated yet", "knowledge_refs": [".knowledges/docs/spec.md"] }
                }),
            )
            .await
            .unwrap_err();
    assert_eq!(unauth_ticket.code, "ticket_create_not_delegated");

    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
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

    let bad_no_refs = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({ "name": "ticket.create", "arguments": { "title": "No refs" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_no_refs.code, "invalid_params");

    let bad_trav = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Traversal",
                    "knowledge_refs": [".knowledges/../src/lib.rs"]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_trav.code, "invalid_params");

    // 3. Create two tickets (T1 ready, T2 will expire to pending) + T3 depending on T2
    let t1 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Edit alpha",
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "alpha" }],
                    "knowledge_refs": [".knowledges/docs/spec.md"]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    let t2 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-2",
            Some(kw_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Edit beta",
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "beta" }],
                    "knowledge_refs": [".knowledges/docs/spec.md"]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    let t3 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-3",
            Some(kw_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Depends on beta",
                    "scope": ["src/lib.rs"],
                    "knowledge_refs": [".knowledges/docs/spec.md"],
                    "depends_on": [t2]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t1 } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws_id,
        "agent-2",
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t2 } }),
    )
    .await
    .unwrap();

    // 4. buffer.open rejects expires_in_ms > MAX_VIRTUAL_SESSION_TTL_MS and scope: []
    let bad_ttl = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t1,
                    "path": "src/lib.rs",
                    "symbol": "alpha",
                    "expires_in_ms": domain::MAX_VIRTUAL_SESSION_TTL_MS + 1
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ttl.code, "invalid_params");

    let bad_scope = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t1,
                    "path": "src/other.rs",
                    "expires_in_ms": 60_000
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_scope.code, "scope_denied");

    // 5. Open buffers on distinct symbols -> out-of-manifest symbol is rejected
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.open",
            "arguments": {
                "ticket_id": t1,
                "path": "src/lib.rs",
                "symbol": "alpha",
                "expires_in_ms": 120_000
            }
        }),
    )
    .await
    .unwrap();

    let lock_conflict = rt
        .call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t2,
                    "path": "src/lib.rs",
                    "symbol": "alpha",
                    "expires_in_ms": 60_000
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(lock_conflict.code, "scope_denied");

    rt.call_in_workspace(
        &ws_id,
        "agent-2",
        &json!({
            "name": "buffer.open",
            "arguments": {
                "ticket_id": t2,
                "path": "src/lib.rs",
                "symbol": "beta",
                "expires_in_ms": 60_000
            }
        }),
    )
    .await
    .unwrap();

    // 6. AST symbol.replace + buffer.preview on T1
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "symbol.replace",
            "arguments": {
                "ticket_id": t1,
                "path": "src/lib.rs",
                "symbol": "alpha",
                "content": "pub fn alpha() -> i32 { 42 }"
            }
        }),
    )
    .await
    .unwrap();
    let prev = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.preview",
                "arguments": { "ticket_id": t1, "path": "src/lib.rs" }
            }),
        )
        .await
        .unwrap();
    assert!(prev["content"].as_str().unwrap().contains("42"));

    // 7. Expire T2 via claim_hold_at + claim_expires_at in the past + janitor tick -> T2 pending (expired),
    //    T3 cascaded to pending (reference pending), T2 buffer frozen.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
                .execute(
                    "UPDATE tickets SET claim_hold_at = 1, claim_expires_at = 2 WHERE workspace_id = ?1 AND id = ?2",
                    params![&ws_id, &t2],
                )
                .unwrap();
    }
    rt.run_janitor_tick(now_ms()).unwrap();
    {
        let db = mcp_studio_core::lock(&rt.db);
        let t2_row = repo::get_ticket(db.conn(), &ws_id, &t2).unwrap().unwrap();
        let t3_row = repo::get_ticket(db.conn(), &ws_id, &t3).unwrap().unwrap();
        assert_eq!(t2_row.state, "pending");
        assert_eq!(t2_row.pending_reason, "expired");
        assert_eq!(t3_row.state, "pending");
        assert_eq!(t3_row.pending_reason, "reference pending");
    }

    // 8. virtual.merge commits ready T1 and excludes pending T2/T3 in `excluded_pending`
    let merged = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "virtual.merge",
                "arguments": {
                    "comment": "Merge ready virtual buffer changes for alpha while excluding pending tickets"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(merged["merged"].as_array().unwrap().len(), 1);
    assert_eq!(merged["merged"][0]["ticket_id"], t1);
    let excl = merged["excluded_pending"].as_array().unwrap();
    assert!(
        excl.iter()
            .any(|x| x["ticket_id"] == t2 && x["reason"] == "expired")
    );
    assert!(
        excl.iter()
            .any(|x| x["ticket_id"] == t3 && x["reason"] == "reference pending")
    );

    let on_disk = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
    assert!(on_disk.contains("pub fn alpha() -> i32 { 42 }"));

    // 9. ticket.delete requires reason, writes `## Ticket Log` + `ticket-history.md`, and audits
    let no_reason = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({ "name": "ticket.delete", "arguments": { "ticket_id": t1, "reason": "   " } }),
        )
        .await
        .unwrap_err();
    assert_eq!(no_reason.code, "delete_reason_required");

    let del = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "ticket.delete",
                "arguments": { "ticket_id": t1, "reason": "merged alpha to trunk" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(del["deleted"], true);
    let spec_after = std::fs::read_to_string(proj.join(".knowledges/docs/spec.md")).unwrap();
    assert!(spec_after.contains("## Ticket Log"));
    assert!(spec_after.contains("AI (agent:agent-1)"));
    assert!(spec_after.contains("merged alpha to trunk"));
    let hist_after = std::fs::read_to_string(proj.join(".knowledges/ticket-history.md")).unwrap();
    assert!(hist_after.contains(&t1));

    // 10. Create a brand-new nested file via buffer.open -> buffer.patch -> buffer.commit
    let t_new = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(kw_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Create new module file",
                    "ticket_type": "feature",
                    "files": [{ "op": "create", "path": "src/new_mod/created.rs" }],
                    "knowledge_refs": [".knowledges/docs/spec.md"]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_new } }),
    )
    .await
    .unwrap();
    let opened_new = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t_new,
                    "path": "src/new_mod/created.rs",
                    "expires_in_ms": 60_000
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(opened_new["created"], true);
    assert!(!proj.join("src/new_mod/created.rs").exists());

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_new,
                "path": "src/new_mod/created.rs",
                "start": 0,
                "end": 0,
                "replacement": "pub fn created_hello() -> &'static str { \"ok\" }\n"
            }
        }),
    )
    .await
    .unwrap();
    let prev_new = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.preview",
                "arguments": { "ticket_id": t_new, "path": "src/new_mod/created.rs" }
            }),
        )
        .await
        .unwrap();
    assert!(
        prev_new["content"]
            .as_str()
            .unwrap()
            .contains("created_hello")
    );

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": t_new,
                "comment": "Create new nested module src/new_mod/created.rs with created_hello"
            }
        }),
    )
    .await
    .unwrap();
    let new_on_disk = std::fs::read_to_string(proj.join("src/new_mod/created.rs")).unwrap();
    assert!(new_on_disk.contains("pub fn created_hello()"));

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f10_symbol_queries_cow_branching_batch_budgets_line_ending_and_delta_metrics() {
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f10-{}-{}",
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
        "pub fn compute(x: i32) -> i32 { x + 1 }
pub fn caller() -> i32 { compute(5) }
",
    )
    .unwrap();

    let (rt, ws_id) = {
        let db_path = proj.join("studio.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &proj.join("bak"), 1).unwrap();
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f10-ws".into(),
                title: "F10 Workspace".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "f10-mcp".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        rt.set_journal_root(proj.join("buffers"));
        rt.set_line_ending(mcp_studio_core::editor::commit::LineEnding::Crlf);
        rt.start_queue();
        (rt, ws.id)
    };

    // 1. T-10.1: symbol.list, symbol.find, symbol.references
    let listed = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.list", "arguments": { "path": "src/lib.rs" } }),
        )
        .await
        .unwrap();
    assert_eq!(listed["total"], 2);
    assert_eq!(listed["truncated"], false);

    let found = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.find", "arguments": { "path": "src/lib.rs", "name": "compute" } }),
            )
            .await
            .unwrap();
    assert_eq!(found["found"], true);
    assert_eq!(found["symbol"]["kind"], "function");
    assert!(found.get("graph").is_none());

    let missing = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.find", "arguments": { "path": "src/lib.rs", "name": "nonexistent_sym" } }),
        )
        .await
        .unwrap();
    assert_eq!(missing["found"], false);
    assert!(missing.get("graph").is_none());

    let refs = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.references", "arguments": { "path": "src/lib.rs", "name": "compute" } }),
            )
            .await
            .unwrap();
    assert_eq!(refs["total"], 1);

    // T-10.4: symbol_info_budget enforces upstream truncation
    rt.set_output_budgets(256, 32_768);
    let capped = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.list", "arguments": { "path": "src/lib.rs" } }),
        )
        .await
        .unwrap();
    assert_eq!(capped["truncated"], true);
    assert_eq!(capped["omitted_count"], 1);
    rt.set_output_budgets(8_192, 32_768);

    seed_test_project_profile(&proj);

    // 2. T-10.2 & T-10.3: Create + claim ticket, open buffer, CoW branch experiment (drop + promote) via batch.exec
    let f10_sid = delegate_test_ticket_session(&rt, &ws_id);
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&f10_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "F10 CoW & batch",
                    "scope": ["src/lib.rs"],
                    "knowledge_refs": [".knowledges/docs/plan.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    let batch = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "ticket_id": tid,
                        "return_only_final": true,
                        "steps": [
                            { "name": "ticket.claim", "arguments": {} },
                            { "name": "buffer.open", "arguments": { "path": "src/lib.rs", "expires_in_ms": 60000 } },
                            { "name": "buffer.branch", "arguments": { "branch": "exp-bad" } },
                            { "name": "symbol.replace", "arguments": { "path": "src/lib.rs", "branch": "exp-bad", "symbol": "compute", "content": "pub fn compute(x: i32) -> i32 { -999 }" } },
                            { "name": "buffer.branch_drop", "arguments": { "branch": "exp-bad" } },
                            { "name": "buffer.branch", "arguments": { "branch": "exp-good" } },
                            { "name": "symbol.replace", "arguments": { "path": "src/lib.rs", "branch": "exp-good", "symbol": "compute", "content": "pub fn compute(x: i32) -> i32 { x * 10 }" } },
                            { "name": "buffer.branch_promote", "arguments": { "branch": "exp-good" } },
                            { "name": "buffer.preview", "arguments": { "path": "src/lib.rs" } }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
    assert_eq!(batch["ok"], true);
    assert_eq!(batch["steps_executed"], 9);
    assert!(
        batch.get("results").is_none(),
        "return_only_final omits intermediate results"
    );
    let preview_txt = batch["result"]["content"].as_str().unwrap();
    assert!(preview_txt.contains("x * 10"));
    assert!(!preview_txt.contains("-999"));

    // 3. T-10.4 & T-10.5: Commit normalizes CRLF and records delta efficiency metrics
    let committed = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Normalize CRLF line endings in src/lib.rs and record delta efficiency metrics"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);

    let disk_bytes = std::fs::read(proj.join("src/lib.rs")).unwrap();
    assert!(
        disk_bytes.windows(2).any(|w| w == b"\r\n"),
        "LineEnding::Crlf must normalize line endings on disk"
    );

    let metrics = rt.metrics_for(&ws_id);
    assert_eq!(metrics.patch_ops, 2);
    assert!(metrics.total_patch_bytes > 0);
    assert!(metrics.total_target_file_bytes >= metrics.total_patch_bytes);

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f11_intent_manifest_eager_locking_multifile_and_atomic_delete() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f11-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src/legacy")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/arch.md"), "# Arch\n").unwrap();
    std::fs::write(
        proj.join("src/router.rs"),
        "pub fn register_routes() -> usize { 1 }\npub fn health() -> bool { true }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/legacy/old_auth.rs"),
        "pub fn legacy_check() -> bool { false }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub mod router;\npub mod legacy { pub mod old_auth; }\n",
    )
    .unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f11-ws".into(),
                title: "F11 Manifest WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f11".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap()
        .id
    };

    seed_test_project_profile(&proj);
    let f11_sid = delegate_test_ticket_session(&rt, &ws_id);

    // 1. Validation rejections on ticket.create:
    // (a) op: "create" on existing file rejected
    let err_exists = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&f11_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Duplicate file",
                    "ticket_type": "feature",
                    "files": [{ "op": "create", "path": "src/router.rs" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_exists.code, "invalid_params");

    // (b) op: "update" with non-existent AST symbol rejected
    let err_sym = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Missing symbol",
                        "files": [{ "op": "update", "path": "src/router.rs", "symbol": "does_not_exist" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
    assert_eq!(err_sym.code, "symbol_not_found");

    // (c) op: "delete" on Rust module still referenced in src/lib.rs without updating src/lib.rs rejected
    let err_ref = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&f11_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Dangling delete",
                    "ticket_type": "cleanup",
                    "files": [{ "op": "delete", "path": "src/legacy/old_auth.rs" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_ref.code, "invalid_params");
    assert!(err_ref.message.contains("src/lib.rs"));

    // 2. Valid multi-op manifest ticket: create + symbol-scoped update + whole-file delete + update lib.rs
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&f11_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Migrate auth to JWT",
                    "ticket_type": "feature",
                    "files": [
                        { "op": "create", "path": "src/auth/jwt.rs" },
                        { "op": "update", "path": "src/router.rs", "symbol": "register_routes" },
                        { "op": "delete", "path": "src/legacy/old_auth.rs" },
                        { "op": "update", "path": "src/lib.rs" }
                    ],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid_main = created["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(created["ticket_type"], "feature");

    // Conflicting ticket on same symbol `register_routes` vs parallel ticket on `health`
    let tid_conflict = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-2",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Conflict register_routes",
                        "files": [{ "op": "update", "path": "src/router.rs", "symbol": "register_routes" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

    let tid_parallel = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-2",
            Some(&f11_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Update health endpoint",
                    "ticket_type": "bugfix",
                    "files": [{ "op": "update", "path": "src/router.rs", "symbol": "health" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Eager locking on claim: tid_main locks all manifest entries atomically
    let claimed_main = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_main } }),
        )
        .await
        .unwrap();
    assert_eq!(claimed_main["state"], "claimed");

    // tid_conflict fails fast at ticket.claim before opening any buffer
    let err_claim_conflict = rt
        .call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_conflict } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_claim_conflict.code, "lock_conflict");

    // tid_parallel (symbol `health` on same `src/router.rs`) succeeds in parallel!
    let claimed_parallel = rt
        .call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_parallel } }),
        )
        .await
        .unwrap();
    assert_eq!(claimed_parallel["state"], "claimed");

    // 4. Multi-file virtual session on tid_main: open 4 files in one ticket
    let open_jwt = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/auth/jwt.rs",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(open_jwt["op"], "create");
    assert_eq!(open_jwt["created"], true);

    let open_router = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/router.rs",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(open_router["op"], "update");

    let open_del = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/legacy/old_auth.rs",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(open_del["op"], "delete");
    assert_eq!(open_del["staged_delete"], true);

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.open",
            "arguments": {
                "ticket_id": tid_main,
                "path": "src/lib.rs",
                "expires_in_ms": 120_000
            }
        }),
    )
    .await
    .unwrap();

    // Symbol-scoped manifest rejects buffer.patch outside owned symbol (e.g. `health`) AND symbol.replace on non-owned symbol `health`
    let err_whole_patch = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/router.rs",
                    "target": "pub fn health() -> bool { true }",
                    "replacement": "pub fn health() -> bool { false }"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_whole_patch.code, "buffer_error");

    let err_other_sym = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "symbol.replace",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/router.rs",
                    "symbol": "health",
                    "content": "pub fn health() -> bool { false }"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_other_sym.code, "scope_denied");

    // Staged delete file rejects patching
    let err_patch_del = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/legacy/old_auth.rs",
                    "start": 0,
                    "end": 1,
                    "replacement": "x"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_patch_del.code, "buffer_error");

    // Apply valid multi-file edits across jwt.rs, router.rs, and lib.rs
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_main,
                "path": "src/auth/jwt.rs",
                "start": 0,
                "end": 0,
                "replacement": "pub fn verify_jwt() -> bool { true }\n"
            }
        }),
    )
    .await
    .unwrap();

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "symbol.replace",
            "arguments": {
                "ticket_id": tid_main,
                "path": "src/router.rs",
                "symbol": "register_routes",
                "content": "pub fn register_routes() -> usize { 2 }"
            }
        }),
    )
    .await
    .unwrap();

    let lib_len = std::fs::read_to_string(proj.join("src/lib.rs"))
        .unwrap()
        .len();
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_main,
                "path": "src/lib.rs",
                "start": 0,
                "end": lib_len,
                "replacement": "pub mod auth { pub mod jwt; }\npub mod router;\n"
            }
        }),
    )
    .await
    .unwrap();

    // 5. Commit tid_main: creates src/auth/jwt.rs, updates src/router.rs & src/lib.rs, and atomically deletes src/legacy/old_auth.rs
    let commit_res = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_main,
                    "comment": "Replace legacy old_auth module with auth::jwt verification and update router",
                    "split_mappings": [
                        {
                            "from_path": "src/legacy/old_auth.rs",
                            "from_symbol": "legacy_check",
                            "to_path": "src/auth/jwt.rs",
                            "to_symbol": "verify_jwt"
                        },
                        {
                            "from_path": "src/lib.rs",
                            "from_symbol": "legacy",
                            "to_path": "src/lib.rs",
                            "to_symbol": "auth"
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commit_res["committed"], true);
    let committed_files = commit_res["committed_files"].as_array().unwrap();
    assert_eq!(committed_files.len(), 4);
    assert!(proj.join("src/auth/jwt.rs").exists());
    assert!(!proj.join("src/legacy/old_auth.rs").exists());
    let router_after = std::fs::read_to_string(proj.join("src/router.rs")).unwrap();
    assert!(router_after.contains("register_routes() -> usize { 2 }"));
    assert!(router_after.contains("pub fn health() -> bool { true }"));

    // 6. Parallel ticket tid_parallel can now edit `health` cleanly and commit on top of updated router.rs
    rt.call_in_workspace(
        &ws_id,
        "agent-2",
        &json!({
            "name": "buffer.open",
            "arguments": {
                "ticket_id": tid_parallel,
                "path": "src/router.rs",
                "expires_in_ms": 120_000
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws_id,
        "agent-2",
        &json!({
            "name": "symbol.replace",
            "arguments": {
                "ticket_id": tid_parallel,
                "path": "src/router.rs",
                "symbol": "health",
                "content": "pub fn health() -> bool { false }"
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws_id,
        "agent-2",
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": tid_parallel,
                "comment": "Toggle router health check boolean return value in parallel ticket"
            }
        }),
    )
    .await
    .unwrap();
    let router_final = std::fs::read_to_string(proj.join("src/router.rs")).unwrap();
    assert!(router_final.contains("register_routes() -> usize { 2 }"));
    assert!(router_final.contains("pub fn health() -> bool { false }"));

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f12_guided_workflow_scaffold_plan_validate_promote_and_autocomplete() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f12-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&proj).unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f12-ws".into(),
                title: "F12 Workflow WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f12".into(),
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

    // 1a. Fresh project without profiles -> workflow.status reports `profile_onboarding` (D41).
    let st_prof = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st_prof["current_stage"], "profile_onboarding");
    assert_eq!(
        st_prof["next_recommended_action"]["tool"],
        "profile.set_user"
    );
    assert!(st_prof.get("knl_view_detected").is_none());
    assert!(st_prof.get("sync_hint").is_none());

    // Complete Layer 1 (Global User Profile) & Layer 2 (Tier 0 project-profile.md).
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "profile.set_user",
            "arguments": { "role": "solo_dev", "autonomy_level": "execute_first" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "profile.set_project",
            "arguments": {
                "project_type": "backend_service",
                "phase": "dev",
                "stack_familiarity": "intermediate",
                "principles": ["KISS", "YAGNI", "SRP"],
                "user_confirmed": true,
                "confidence_score": 90
            }
        }),
    )
    .await
    .unwrap();

    // 1b. Profiles ready, Tier 1 docs missing -> workflow.status transitions to `bootstrap_knowledge`.
    let st0 = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st0["current_stage"], "bootstrap_knowledge");
    assert_eq!(st0["next_recommended_action"]["tool"], "knowledge.scaffold");
    assert_eq!(st0["knowledge"]["project_profile_ready"], true);
    assert_eq!(st0["knowledge"]["tier1_ready"], false);

    // 2. knowledge.scaffold requires active session delegation (`knowledge_write_delegated`).
    let sess_id = "22222222-3333-4444-5555-666666666666";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            sess_id,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now_ms(),
        )
        .unwrap();
    }
    let err_unauth = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({
                "name": "knowledge.scaffold",
                "arguments": { "preset": "full", "project_name": "Demo App" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_unauth.code, "knowledge_write_not_delegated");

    // Delegate knowledge.write to session and scaffold full + feature docs idempotently.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            sess_id,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap();
    }
    let scaf_full = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({
                "name": "knowledge.scaffold",
                "arguments": { "preset": "full", "project_name": "Demo App" }
            }),
        )
        .await
        .unwrap();
    assert!(
        scaf_full["created"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".knowledges/docs/architecture.md")
    );
    assert!(
        scaf_full["created"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".knowledges/roadmap.md")
    );
    let scaf_feat = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({
                "name": "knowledge.scaffold",
                "arguments": { "preset": "feature", "feature_slug": "jwt-auth" }
            }),
        )
        .await
        .unwrap();
    assert!(
        scaf_feat["created"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".knowledges/features/jwt-auth_prd.md")
    );
    assert!(
        scaf_feat["created"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".knowledges/features/jwt-auth_plan.md")
    );
    let map_text = std::fs::read_to_string(proj.join(".knowledges/map.json")).unwrap();
    assert!(map_text.contains("jwt-auth_prd.md"));
    assert!(map_text.contains("jwt-auth_plan.md"));

    // Seed existing source file for the subsequent multi-ticket plan validation.
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("src/router.rs"),
        "pub fn register_routes() -> usize { 1 }\n",
    )
    .unwrap();

    // 3. After scaffolding Tier 1-3 -> workflow.status transitions to `planning`.
    let st1 = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st1["current_stage"], "planning");
    assert_eq!(st1["knowledge"]["tier1_ready"], true);
    assert_eq!(st1["next_recommended_action"]["tool"], "plan.create");

    // 4. plan.create requires explicit ticket lifecycle delegation on the session.
    let err_plan_unauth = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({
                "name": "plan.create",
                "arguments": { "title": "Unauthorized Plan" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_plan_unauth.code, "ticket_create_not_delegated");

    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            sess_id,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }

    // Create a multi-ticket sprint Plan where T2 depends on file created by T1.
    let created_plan = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "plan.create",
                    "arguments": {
                        "title": "Sprint 1 - Auth",
                        "goal": "Implement JWT auth module and mount routes",
                        "kind": "sprint",
                        "knowledge_refs": [".knowledges/features/jwt-auth_prd.md"],
                        "milestones": [
                            { "id": "M1", "title": "Core Auth", "exit_criteria": ["JWT helper & router tests pass"] }
                        ],
                        "draft_tickets": [
                            {
                                "ref_key": "T2",
                                "milestone": "M1",
                                "title": "Update router and newly created jwt file",
                                "ticket_type": "feature",
                                "files": [
                                    { "op": "update", "path": "src/router.rs", "symbol": "register_routes" },
                                    { "op": "update", "path": "src/jwt.rs" }
                                ],
                                "depends_on_keys": ["T1"]
                            },
                            {
                                "ref_key": "T1",
                                "milestone": "M1",
                                "title": "Create jwt module",
                                "ticket_type": "feature",
                                "files": [
                                    { "op": "create", "path": "src/jwt.rs" }
                                ]
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
    let plan_id = created_plan["plan_id"].as_str().unwrap().to_string();
    assert_eq!(created_plan["status"], "draft");

    // 5. plan.validate runs readiness gate & topological order (`T1` before `T2`).
    let validated = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "plan.validate", "arguments": { "plan_id": plan_id } }),
        )
        .await
        .unwrap();
    assert_eq!(validated["valid"], true);
    assert_eq!(validated["status"], "ready");
    assert_eq!(validated["execution_order"], json!(["T1", "T2"]));

    // 6. Enable require_plan_approval -> plan.promote blocked until approved.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                require_plan_approval: Some(true),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    }
    let err_unapproved = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({ "name": "plan.promote", "arguments": { "plan_id": plan_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_unapproved.code, "plan_approval_required");

    // Approve plan -> plan.promote atomically creates T1 and T2 with dependency edge.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::plans::approve_plan(
            conn.conn(),
            &ws_id,
            &plan_id,
            "operator",
            now_ms(),
        )
        .unwrap();
    }
    let promoted = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sess_id),
            &json!({ "name": "plan.promote", "arguments": { "plan_id": plan_id } }),
        )
        .await
        .unwrap();
    assert_eq!(promoted["status"], "promoted");
    assert_eq!(promoted["tickets_created"], 2);
    let t1_id = promoted["tickets"][0]["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    let t2_id = promoted["tickets"][1]["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 7. workflow.status now reports `execution` with T1 in `ready_to_claim` and T2 in `blocked`.
    let st2 = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st2["current_stage"], "execution");
    assert_eq!(st2["next_recommended_action"]["tool"], "ticket.claim");
    assert_eq!(
        st2["tickets"]["ready_to_claim"].as_array().unwrap().len(),
        1
    );
    assert_eq!(st2["tickets"]["blocked"].as_array().unwrap().len(), 1);

    // 8. Complete T1 and T2 -> Plan auto-completes and workflow.status reaches `review_and_sync`.
    for tid in [&t1_id, &t2_id] {
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();
        for st in ["in_progress", "review", "done"] {
            rt.call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": st } }),
            )
            .await
            .unwrap();
        }
    }
    let read_done = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "plan.read", "arguments": { "plan_id": plan_id } }),
        )
        .await
        .unwrap();
    assert_eq!(read_done["status"], "completed");
    assert_eq!(read_done["progress"]["done"], 2);

    let st3 = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st3["current_stage"], "review_and_sync");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f13_git_and_gh_scopes_guardrails_and_workflow() {
    assert_eq!(crate::auth::required_scope("git.status"), "git:read");
    assert_eq!(crate::auth::required_scope("git.commit"), "git:write");
    assert_eq!(crate::auth::required_scope("gh.actions_list"), "gh:read");
    assert_eq!(crate::auth::required_scope("gh.actions_rerun"), "gh:write");

    let rt = runtime();
    rt.start_queue();

    let repo_dir = std::env::temp_dir().join(format!(
        "mcp-studio-f13-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    let init_ok = std::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo_dir)
        .output()
        .unwrap()
        .status
        .success();
    assert!(init_ok, "git init must succeed in temp test repo");
    let _ = std::process::Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&repo_dir)
        .output();
    let _ = std::process::Command::new("git")
        .args(["config", "user.name", "Test Agent"])
        .current_dir(&repo_dir)
        .output();
    let _ = std::process::Command::new("git")
        .args(["add", "."])
        .current_dir(&repo_dir)
        .output();
    let _ = std::process::Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(&repo_dir)
        .output();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f13-ws".into(),
                title: "F13 Git WS".into(),
                description: String::new(),
                project_dir: repo_dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f13".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: r#"[".env","secrets/"]"#.into(),
            },
            100,
        )
        .unwrap()
        .id
    };

    // Raw `git` in job.start remains blocked.
    let job_git_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "job.start",
                "arguments": { "program": "git", "args": ["status"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(job_git_err.code, "policy_denied");

    // Create feature branch via git.branch_create.
    let br = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "git.branch_create",
                "arguments": { "name": "feat/d33-git-scope" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(br["created"], true);
    assert_eq!(br["branch"], "feat/d33-git-scope");

    // Empty commit rejected before staging.
    let empty_commit_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "git.commit",
                "arguments": { "message": "empty should fail" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(empty_commit_err.code, "nothing_staged");

    // Path traversal, `.git` internals, and workspace `ignored_paths` rejected on git.add.
    for bad_path in ["../outside.txt", ".git/config", ".env", "secrets/key.pem"] {
        let deny_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "git.add",
                    "arguments": { "paths": [bad_path] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            deny_err.code, "scope_denied",
            "expected scope_denied for {bad_path}"
        );
    }

    // Modify file -> git.status -> git.add -> git.commit -> git.log.
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    let st = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "git.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(st["branch"], "feat/d33-git-scope");
    assert_eq!(st["clean"], false);

    rt.call_in_workspace(
        &ws_id,
        "agent-1",
        &json!({
            "name": "git.add",
            "arguments": { "paths": ["src/lib.rs"] }
        }),
    )
    .await
    .unwrap();

    let cmt = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "git.commit",
                "arguments": { "message": "bump version to 2" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(cmt["committed"], true);
    assert!(cmt["commit_hash"].as_str().unwrap().len() >= 7);

    let log = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "git.log", "arguments": { "limit": 2 } }),
        )
        .await
        .unwrap();
    assert_eq!(log["commits"][0]["subject"], "bump version to 2");

    // Force push is rejected by safety policy.
    let force_push_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "git.push",
                "arguments": { "branch": "feat/d33-git-scope", "force": true }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(force_push_err.code, "destructive_op_rejected");

    // Invalid repo format on gh.* is rejected cleanly.
    let bad_repo_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "gh.actions_list",
                "arguments": { "repo": "not-a-valid-slug" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_repo_err.code, "invalid_params");

    std::fs::remove_dir_all(&repo_dir).ok();
}

#[tokio::test]
async fn workflow_status_reports_session_role_wait_vs_code_and_rules() {
    let rt = runtime();
    let worker_sid = "99999999-1111-4222-8333-444444444444";
    let planner_sid = "88888888-1111-4222-8333-444444444444";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for (sid, agent) in [(worker_sid, "worker-1"), (planner_sid, "planner-1")] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                DEFAULT_WORKSPACE,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(agent),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
        }
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            DEFAULT_WORKSPACE,
            planner_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }

    // 1. Worker session with no open tickets -> instructed to WAIT
    let w_wait = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "worker-1",
            Some(worker_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(w_wait["session_role"]["role"], "worker");
    assert_eq!(w_wait["session_role"]["can_manage_tickets"], false);
    assert_eq!(w_wait["next_recommended_action"]["mode"], "wait");
    assert_eq!(w_wait["coding_lifecycle"]["coding_allowed_now"], false);
    assert!(w_wait["ticket_creation_rules"]["required_fields"].is_array());

    // 2. Planner session -> role lead_planner, creates a ticket
    let p_plan = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "planner-1",
            Some(planner_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(p_plan["session_role"]["role"], "lead_planner");
    assert_eq!(p_plan["session_role"]["can_manage_tickets"], true);

    let created = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "planner-1",
            Some(planner_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Worker task",
                    "scope": ["src/lib.rs"],
                    "knowledge_refs": [".knowledges/docs/plan.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    // 3. Worker sees ready_to_claim -> instructed to CLAIM, then after claim instructed to CODE
    let w_claim = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "worker-1",
            Some(worker_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(w_claim["next_recommended_action"]["mode"], "claim");
    assert_eq!(w_claim["next_recommended_action"]["tool"], "ticket.claim");

    rt.call_in_workspace_with_session(
        DEFAULT_WORKSPACE,
        "worker-1",
        Some(worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();

    let w_code = rt
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "worker-1",
            Some(worker_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(w_code["next_recommended_action"]["mode"], "code");
    assert_eq!(w_code["coding_lifecycle"]["coding_allowed_now"], true);
    assert_eq!(w_code["session_role"]["my_active_tickets"][0]["id"], tid);
}

#[tokio::test]
async fn f15_t2_incremental_cross_file_index_and_rename_preview() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f15-t2-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj.join("scripts")).unwrap();
    std::fs::write(
        proj.join(".knowledges/docs/arch.md"),
        "# Arch
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/pricing.ts"),
        "export function computeDiscount(price: number): number {
    return price * 0.1;
}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/checkout.ts"),
        "import { computeDiscount } from './pricing';
export function finalPrice(p: number): number {
    return p - computeDiscount(p);
}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("scripts/player.gd"),
        "class_name Player
func heal(amount: int) -> int:
	return amount
",
    )
    .unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f15-t2-ws".into(),
                title: "F15 T2 Symbol Index WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f15-t2".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap()
        .id
    };

    // 1. Workspace-wide symbol.find without `path` discovers symbols across TS and GDScript
    let find_ts = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.find", "arguments": { "name": "computeDiscount" } }),
        )
        .await
        .unwrap();
    assert_eq!(find_ts["found"], true);
    assert_eq!(find_ts["scope"], "workspace");
    assert_eq!(find_ts["definitions"][0]["path"], "src/pricing.ts");
    assert_eq!(find_ts["definitions"][0]["language"], "typescript");

    let find_gd = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.find", "arguments": { "name": "heal" } }),
        )
        .await
        .unwrap();
    assert_eq!(find_gd["found"], true);
    assert_eq!(find_gd["definitions"][0]["path"], "scripts/player.gd");
    assert_eq!(find_gd["definitions"][0]["language"], "gdscript");

    // 2. Workspace-wide symbol.references traces cross-file references in src/checkout.ts
    let refs_res = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.references", "arguments": { "name": "computeDiscount" } }),
        )
        .await
        .unwrap();
    assert_eq!(refs_res["scope"], "workspace");
    assert_eq!(refs_res["total"], 2);
    assert_eq!(
        refs_res["affected_files"],
        json!(["src/checkout.ts", "src/pricing.ts"])
    );

    seed_test_project_profile(&proj);

    // 3. Ticket covering only `src/pricing.ts` -> `symbol.rename(preview=true)` detects `src/checkout.ts` as out_of_manifest_files
    let sid = "15151515-1111-4222-8333-444444444444";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }

    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Update pricing discount",
                    "files": [{ "op": "update", "path": "src/pricing.ts" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    let preview = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "symbol.rename",
                "arguments": {
                    "ticket_id": tid,
                    "old_name": "computeDiscount",
                    "new_name": "calcDiscount",
                    "preview": true
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(preview["preview"], true);
    assert_eq!(preview["in_manifest_files"], json!(["src/pricing.ts"]));
    assert_eq!(preview["out_of_manifest_files"], json!(["src/checkout.ts"]));
    assert_eq!(preview["safe_single_file"], false);
    assert_eq!(
        preview["suggested_manifest_targets"],
        json!([{ "op": "update", "path": "src/checkout.ts" }])
    );

    // 4. Multi-language AST edit (`symbol.insert` on TypeScript) + `buffer.commit` updates SQLite index incrementally
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": tid, "path": "src/pricing.ts", "expires_in_ms": 60_000 }
        }),
    )
    .await
    .unwrap();

    let live_rename = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "symbol.rename",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/pricing.ts",
                    "old_name": "computeDiscount",
                    "new_name": "calcDiscount"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        live_rename["cross_file_warnings"]["out_of_manifest_files"],
        json!(["src/checkout.ts"])
    );

    rt.bypass_commit_parity_for_test
        .store(true, std::sync::atomic::Ordering::Relaxed);
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": tid,
                "comment": "Rename computeDiscount to calcDiscount in pricing module for incremental index test"
            }
        }),
    )
    .await
    .unwrap();
    rt.bypass_commit_parity_for_test
        .store(false, std::sync::atomic::Ordering::Relaxed);

    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": tid, "path": "src/pricing.ts", "expires_in_ms": 60_000 }
        }),
    )
    .await
    .unwrap();

    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "symbol.insert",
            "arguments": {
                "ticket_id": tid,
                "path": "src/pricing.ts",
                "symbol": "calcDiscount",
                "position": "after",
                "text": "
export function computeTax(amount: number): number {
    return amount * 0.05;
}
"
            }
        }),
    )
    .await
    .unwrap();

    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": tid,
                "comment": "Insert computeTax helper into pricing.ts for workspace symbol index sync"
            }
        }),
    )
    .await
    .unwrap();

    // Newly inserted `computeTax` is immediately queryable via workspace-wide `symbol.find`
    let find_new = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.find", "arguments": { "name": "computeTax" } }),
        )
        .await
        .unwrap();
    assert_eq!(find_new["found"], true);
    assert_eq!(find_new["definitions"][0]["path"], "src/pricing.ts");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn f15_t3_t4_t5_lsp_fallback_structured_diagnostics_and_batch_piping() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-f15-gate-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj.join("scripts")).unwrap();
    std::fs::write(
        proj.join(".knowledges/docs/arch.md"),
        "# Arch
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/pricing.ts"),
        "export function computeDiscount(price: number): number {
    return price * 0.1;
}

export function computeTax(price: number): number {
    return price * 0.05;
}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/checkout.ts"),
        "export function finalPrice(p: number): number {
    return p;
}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("scripts/player.gd"),
        "class_name Player
func move_unit(delta: float) -> void:
	pass
",
    )
    .unwrap();

    // 1. T-15.3: Workspace configured with `symbol_source = "lsp"` is accepted and falls back cleanly
    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "f15-gate-ws".into(),
                title: "F15 Gate G15 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-f15-gate".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "lsp".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap()
        .id
    };

    // Phase 27 (D44): Strict `symbol_source = "lsp"` rejects undelegated sessions with `lsp_not_delegated`
    let undelegated_lsp_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(undelegated_lsp_err.code, "lsp_not_delegated");

    // Once a session is explicitly delegated for LSP execution, strict `symbol_source = "lsp"`
    // reaches the LSP sidecar layer and returns `ast_error` when no GDScript LSP binary is installed
    let lsp_sid = "15151515-aaaa-4333-8444-555555555555";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            lsp_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
            conn.conn(),
            &ws_id,
            lsp_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap();
    }
    let strict_lsp_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(lsp_sid),
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(strict_lsp_err.code, "ast_error");
    assert!(
        strict_lsp_err
            .message
            .contains("no LSP server binary or TCP endpoint available"),
        "unexpected strict LSP error: {}",
        strict_lsp_err.message
    );

    // Switching to `symbol_source = "auto"` falls back cleanly to built-in `tree-sitter`
    {
        let conn = mcp_studio_core::lock(&rt.db);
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
    rt.invalidate_workspace_meta(&ws_id);
    let gd_syms = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap();
    assert_eq!(gd_syms["symbols"][0]["name"], "Player");
    assert_eq!(gd_syms["symbols"][1]["name"], "move_unit");

    seed_test_project_profile(&proj);

    // 2. T-15.4: `ticket.check` parses structured diagnostics and maps `(file, line, symbol)`
    let sid = "15151515-2222-4333-8444-555555555555";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }

    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Fix pricing return type",
                    "files": [{ "op": "update", "path": "src/pricing.ts" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();

    let tsc_sample =
        "src/pricing.ts(2,5): error TS2322: Type 'string' is not assignable to type 'number'.
                          src/checkout.ts(2,5): warning TS6133: Unused variable.
";
    let check_all = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.check",
                "arguments": { "raw_output": tsc_sample }
            }),
        )
        .await
        .unwrap();
    assert_eq!(check_all["diagnostic_summary"]["checker"], "tsc");
    assert_eq!(check_all["diagnostic_summary"]["total"], 2);
    assert_eq!(check_all["diagnostic_summary"]["errors"], 1);
    assert_eq!(check_all["diagnostic_summary"]["warnings"], 1);
    assert_eq!(check_all["diagnostics"][0]["symbol"], "computeDiscount");
    assert_eq!(check_all["diagnostics"][0]["symbol_kind"], "function");
    assert_eq!(check_all["diagnostics"][1]["symbol"], "finalPrice");

    let check_scoped = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.check",
                "arguments": { "raw_output": tsc_sample, "scope_to_ticket": true }
            }),
        )
        .await
        .unwrap();
    assert_eq!(check_scoped["diagnostic_summary"]["total"], 1);
    assert_eq!(check_scoped["diagnostics"][0]["file"], "src/pricing.ts");

    // 3. T-15.5: `batch.exec` output piping (`$step.<id>.<field_path>`, `$prev`) + `filter` + `project`
    let batch = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "batch.exec",
                "arguments": {
                    "return_only_final": true,
                    "project": ["found", "path", "symbol.name", "symbol.start_line"],
                    "steps": [
                        {
                            "id": "list_pricing",
                            "name": "symbol.list",
                            "arguments": { "path": "src/pricing.ts" },
                            "filter": {
                                "field": "symbols",
                                "where": { "name": "computeTax" }
                            },
                            "project": ["symbols[].name", "symbols[].start_line"]
                        },
                        {
                            "id": "find_tax",
                            "name": "symbol.find",
                            "arguments": {
                                "name": "$step.list_pricing.symbols[0].name"
                            }
                        },
                        {
                            "name": "symbol.find",
                            "arguments": {
                                "name": "$step.list_pricing.symbols[0].name",
                                "path": "$prev.definitions[0].path"
                            }
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(batch["ok"], true);
    assert_eq!(batch["steps_executed"], 3);
    assert_eq!(batch["result"]["found"], true);
    assert_eq!(batch["result"]["path"], "src/pricing.ts");
    assert_eq!(batch["result"]["symbol"]["name"], "computeTax");
    assert_eq!(batch["result"]["symbol"]["start_line"], 5);
    assert!(batch["result"].get("symbol_info_budget").is_none());

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn aud15_aud16_batch_exec_advanced_filter_aggregate_for_each_and_when() {
    let rt = runtime();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-batch-ext-{}-{}",
        std::process::id(),
        short_id()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/a.rs"),
        "pub fn alpha_one() -> i32 { 1 }
fn internal_helper() -> i32 { 2 }
pub struct OrderItem { pub id: u64 }
pub fn shared_fn() -> i32 { 0 }
",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/b.rs"),
        "pub fn alpha_two() -> i32 { 3 }
pub fn beta_calc() -> i32 { 4 }
pub fn shared_fn() -> i32 { 5 }
",
    )
    .unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("batch-ext-{}", short_id()),
                title: "Batch Ext WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-batch-ext".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap();
        ws.id
    };

    // 1. Advanced filter operators (regex, ne, gt, in) + group_by / distinct / sort_by / pluck
    let filter_and_agg = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "return_only_final": false,
                        "steps": [
                            {
                                "id": "all_syms",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "aggregate": { "field": "symbols", "op": "group_by", "by": "kind" }
                            },
                            {
                                "id": "filtered_fns",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "filter": {
                                    "field": "symbols",
                                    "where": {
                                        "kind": { "in": ["function", "fn"] },
                                        "name": { "regex": "^alpha_", "ne": "internal_helper" },
                                        "start_line": { "gte": 1, "lt": 10 }
                                    }
                                },
                                "aggregate": { "field": "symbols", "op": "pluck", "by": "name" }
                            },
                            {
                                "id": "sorted_desc",
                                "name": "symbol.list",
                                "arguments": { "path": "src/b.rs" },
                                "aggregate": { "field": "symbols", "op": "sort_by", "by": "start_line", "order": "desc" }
                            },
                            {
                                "id": "distinct_kinds",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "aggregate": { "field": "symbols", "op": "distinct", "by": "kind" }
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
    assert_eq!(filter_and_agg["ok"], true);
    let step_results = filter_and_agg["results"].as_array().unwrap();
    assert_eq!(step_results[0]["result"]["total_items"], 4);
    assert_eq!(step_results[1]["result"], json!(["alpha_one"]));
    let sorted_syms = step_results[2]["result"]["symbols"].as_array().unwrap();
    assert_eq!(sorted_syms[0]["name"], "shared_fn");
    assert_eq!(sorted_syms[1]["name"], "beta_calc");
    assert_eq!(sorted_syms[2]["name"], "alpha_two");
    assert_eq!(step_results[3]["result"]["count"], 2);

    // 2. for_each fan-out + count aggregation + `when` conditional execution & skip
    let fanout_and_when = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "batch.exec",
                "arguments": {
                    "return_only_final": false,
                    "steps": [
                        {
                            "id": "find_alpha",
                            "name": "symbol.find",
                            "arguments": { "name": "shared_fn" },
                            "aggregate": { "field": "definitions", "op": "distinct", "by": "path" }
                        },
                        {
                            "id": "scan_matched_files",
                            "name": "symbol.list",
                            "when": { "ref": "$step.find_alpha.count", "gt": 0 },
                            "for_each": "$step.find_alpha.values",
                            "as": "file_path",
                            "arguments": { "path": "$file_path" },
                            "project": ["path", "symbols[].name"],
                            "aggregate": { "op": "count" }
                        },
                        {
                            "id": "should_skip",
                            "name": "symbol.list",
                            "when": { "ref": "$step.find_alpha.count", "eq": 0 },
                            "arguments": { "path": "src/a.rs" }
                        },
                        {
                            "id": "after_skip",
                            "name": "workflow.status",
                            "when": {
                                "all": [
                                    { "ref": "$step.should_skip.skipped", "eq": true },
                                    { "ref": "$step.scan_matched_files.count", "eq": 2 }
                                ]
                            }
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(fanout_and_when["ok"], true);
    let f_steps = fanout_and_when["results"].as_array().unwrap();
    assert_eq!(f_steps[0]["result"]["count"], 2);
    assert_eq!(f_steps[1]["fanout_count"], 2);
    assert_eq!(f_steps[1]["result"]["count"], 2);
    assert_eq!(f_steps[2]["skipped"], true);
    assert_eq!(f_steps[2]["result"]["skipped"], true);
    assert_eq!(f_steps[3]["ok"], true);
    assert!(f_steps[3].get("skipped").is_none());

    // 3. Enforce MAX_BATCH_FANOUT (64)
    let too_many: Vec<Value> = (0..65).map(|i| json!(format!("f_{i}.rs"))).collect();
    let fanout_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "batch.exec",
                "arguments": {
                    "steps": [
                        {
                            "name": "symbol.list",
                            "for_each": too_many,
                            "arguments": { "path": "$item" }
                        }
                    ]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(fanout_err.code, "invalid_params");
    assert!(fanout_err.message.contains("maximum fan-out"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn aud16_symbol_transform_preview_cow_buffer_and_atomic_commit() {
    let rt = runtime();
    rt.start_queue();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-sym-transform-{}-{}",
        std::process::id(),
        short_id()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
    std::fs::write(
        dir.join(".knowledges/docs/spec.md"),
        "# Spec
",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/api.rs"),
        "pub fn api_ping() -> i32 { 1 }
fn internal_only() -> i32 { 2 }
pub fn api_pong() -> i32 { 3 }
",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/extra.rs"),
        "pub fn api_status() -> i32 { 200 }
",
    )
    .unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("sym-xform-{}", short_id()),
                title: "Sym Transform WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-sym-xform".into(),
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

    seed_test_project_profile(&dir);
    let sid = delegate_test_ticket_session(&rt, &ws_id);
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add #[inline] to public api_* functions in api.rs",
                    "knowledge_refs": [".knowledges/docs/spec.md"],
                    "files": [{ "op": "update", "path": "src/api.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    let query = "(function_item (visibility_modifier) name: (identifier) @name) @target";

    // 1. Workspace-wide preview=true finds matches in both src/api.rs (in_manifest) and src/extra.rs (out_of_manifest)
    let preview = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "symbol.transform",
                "arguments": {
                    "preview": true,
                    "ticket_id": tid,
                    "language": "rust",
                    "query": query,
                    "replacement": "#[inline]\n@target",
                    "where": { "name": { "regex": "^api_" } }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(preview["preview"], true);
    assert_eq!(preview["total_matches"], 3);
    assert_eq!(preview["in_manifest_files"], json!(["src/api.rs"]));
    assert_eq!(preview["out_of_manifest_files"], json!(["src/extra.rs"]));
    assert_eq!(preview["files"][0]["preflight_ok"], true);

    // 2. Claim ticket -> open CoW buffer -> apply symbol.transform -> preview & commit atomically
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": "in_progress" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/api.rs", "expires_in_ms": 120_000 } }),
        )
        .await
        .unwrap();

    let applied = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "symbol.transform",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/api.rs",
                    "query": query,
                    "replacement": "#[inline]\n@target",
                    "where": { "name": { "regex": "^api_" } }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(applied["preview"], false);
    assert_eq!(applied["match_count"], 2);

    let committed = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Annotate api_ping and api_pong functions with inline attribute via AST transform"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);

    let on_disk = std::fs::read_to_string(dir.join("src/api.rs")).unwrap();
    assert!(on_disk.contains("#[inline]\npub fn api_ping()"));
    assert!(on_disk.contains("#[inline]\npub fn api_pong()"));
    assert!(!on_disk.contains("#[inline]\nfn internal_only()"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn f20_t1_durable_queue_checkpoint_and_controlled_boot_replay() {
    let rt = runtime();
    let ws = "ws-dev-0001";

    // 1. Live tool call writes a durable checkpoint and finishes as `completed`
    let live_res = rt
        .call_in_workspace(
            ws,
            "agent-live",
            &json!({
                "name": "workflow.status",
                "arguments": {}
            }),
        )
        .await
        .unwrap();
    assert!(live_res.is_object());
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let recent = mcp_studio_storage::queue::list_recent(conn.conn(), ws, 10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].tool_name, "workflow.status");
        assert!(recent[0].is_idempotent);
        assert_eq!(recent[0].state, "completed");
        assert_eq!(recent[0].attempt_count, 1);
    }

    // 2. Simulate crash leaving 3 unfinished jobs in SQLite:
    //    - idempotent `workflow.status` (attempt 1 of 3) -> should replay & complete
    //    - non-idempotent `ticket.create` -> MUST be abandoned_on_restart (never replayed)
    //    - exhausted idempotent `ticket.list` (attempt 2 of 2) -> marked failed
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for (id, tool) in [
            ("c_crash_idem", "workflow.status"),
            ("c_crash_mut", "ticket.create"),
            ("c_crash_exh", "ticket.list"),
        ] {
            let row = repo::ToolCall {
                id: id.into(),
                workspace_id: ws.into(),
                ticket_id: None,
                agent_id: Some("agent-crash".into()),
                tool_name: tool.into(),
                state: "running".into(),
                idempotency_key: None,
                deadline_at: Some(now + 60_000),
                created_at: now,
                started_at: Some(now),
                finished_at: None,
                error_code: None,
            };
            repo::insert_tool_call(conn.conn(), &row).unwrap();
        }

        mcp_studio_storage::queue::enqueue_checkpoint(
            conn.conn(),
            &mcp_studio_storage::queue::NewDurableJob {
                id: "c_crash_idem",
                workspace_id: ws,
                idempotency_key: Some("idem-replay-1"),
                tool_name: "workflow.status",
                agent_id: "agent-crash",
                session_id: None,
                ticket_id: None,
                is_idempotent: true,
                payload_json: "{}",
                max_attempts: 3,
                now,
            },
        )
        .unwrap();
        mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_idem", now + 1).unwrap();

        mcp_studio_storage::queue::enqueue_checkpoint(
            conn.conn(),
            &mcp_studio_storage::queue::NewDurableJob {
                id: "c_crash_mut",
                workspace_id: ws,
                idempotency_key: Some("mut-no-replay-1"),
                tool_name: "ticket.create",
                agent_id: "agent-crash",
                session_id: None,
                ticket_id: None,
                is_idempotent: false,
                payload_json: r#"{"title":"Must Not Replay"}"#,
                max_attempts: 3,
                now: now + 2,
            },
        )
        .unwrap();
        mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_mut", now + 3).unwrap();

        mcp_studio_storage::queue::enqueue_checkpoint(
            conn.conn(),
            &mcp_studio_storage::queue::NewDurableJob {
                id: "c_crash_exh",
                workspace_id: ws,
                idempotency_key: None,
                tool_name: "ticket.list",
                agent_id: "agent-crash",
                session_id: None,
                ticket_id: None,
                is_idempotent: true,
                payload_json: "{}",
                max_attempts: 2,
                now: now + 4,
            },
        )
        .unwrap();
        mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_exh", now + 5).unwrap();
        mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_exh", now + 6).unwrap();
    }

    // 3. Run boot recovery with IdempotentOnly
    let summary = rt
        .recover_durable_queue_on_boot(mcp_studio_core::queue::ReplayPolicy::IdempotentOnly)
        .unwrap();
    assert_eq!(summary.requeued, 1);
    assert_eq!(summary.abandoned, 1);
    assert_eq!(summary.exhausted, 1);

    // Wait briefly for the replayed idempotent job to finish on the worker pool
    for _ in 0..50 {
        let done = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_idem")
                .unwrap()
                .map(|j| j.state == "completed")
                .unwrap_or(false)
        };
        if done {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    {
        let conn = mcp_studio_core::lock(&rt.db);
        let idem = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_idem")
            .unwrap()
            .unwrap();
        assert_eq!(idem.state, "completed");
        assert_eq!(idem.attempt_count, 2);

        let mut_job = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_mut")
            .unwrap()
            .unwrap();
        assert_eq!(mut_job.state, "abandoned_on_restart");
        assert_eq!(mut_job.attempt_count, 1);

        let exh = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_exh")
            .unwrap()
            .unwrap();
        assert_eq!(exh.state, "failed");

        // Zero duplicate tickets created from the abandoned mutation
        assert!(
            repo::list_tickets(conn.conn(), ws, None)
                .unwrap()
                .is_empty()
        );
    }

    // 4. Verify ReplayPolicy::None abandons even an idempotent queued job
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::queue::enqueue_checkpoint(
            conn.conn(),
            &mcp_studio_storage::queue::NewDurableJob {
                id: "c_crash_none_policy",
                workspace_id: ws,
                idempotency_key: None,
                tool_name: "workflow.status",
                agent_id: "agent-crash",
                session_id: None,
                ticket_id: None,
                is_idempotent: true,
                payload_json: "{}",
                max_attempts: 3,
                now: now_ms(),
            },
        )
        .unwrap();
    }
    let summary_none = rt
        .recover_durable_queue_on_boot(mcp_studio_core::queue::ReplayPolicy::None)
        .unwrap();
    assert_eq!(summary_none.requeued, 0);
    assert_eq!(summary_none.abandoned, 1);
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let j = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_none_policy")
            .unwrap()
            .unwrap();
        assert_eq!(j.state, "abandoned_on_restart");
    }
}

#[tokio::test]
async fn skeleton_preview_self_healing_patch_and_provenance_revert() {
    let rt = runtime();
    let dir = std::env::temp_dir().join(format!("mcp-e2e-prov-{}", short_id()));
    std::fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join(".knowledges/docs/spec.md"), "# Spec\n").unwrap();
    let orig_code =
        "pub fn compute(x: i32) -> i32 {\n    let doubled = x * 2;\n    doubled + 1\n}\n";
    std::fs::write(dir.join("src/math.rs"), orig_code).unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("prov-e2e-{}", short_id()),
                title: "Provenance E2E".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-prov-e2e".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap()
        .id
    };

    seed_test_project_profile(&dir);
    let sid = delegate_test_ticket_session(&rt, &ws_id);
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Update compute formula",
                    "knowledge_refs": [".knowledges/docs/spec.md"],
                    "files": [{ "op": "update", "path": "src/math.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": "in_progress" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/math.rs", "expires_in_ms": 120_000 } }),
        )
        .await
        .unwrap();

    // 1. Skeleton preview prunes function body
    let skel = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.preview",
                "arguments": { "ticket_id": tid, "path": "src/math.rs", "mode": "skeleton" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(skel["mode"], "skeleton");
    assert!(
        skel["content"]
            .as_str()
            .unwrap()
            .contains("pub fn compute(x: i32) -> i32 { /* ... */ }")
    );

    // 2. Stale snippet emits self-healing nearest_match hint
    let miss = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/math.rs",
                        "target": "pub fn compute(x: i32) -> i32 {\n    let doubled = x * 3;\n    doubled + 1\n}",
                        "replacement": "pub fn compute(x: i32) -> i32 {\n    x * 10\n}"
                    }
                }),
            )
            .await
            .unwrap_err();
    assert!(miss.message.contains("nearest_match"));
    assert!(miss.message.contains("x * 2"));

    // 3. Exact snippet patch succeeds and returns compact unified diff
    let patched = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/math.rs",
                    "target": "    let doubled = x * 2;\n    doubled + 1",
                    "replacement": "    x * 10"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(patched["lines_added"], 1);
    assert_eq!(patched["lines_removed"], 2);
    assert!(
        patched["unified_diff"]
            .as_str()
            .unwrap()
            .contains("+    x * 10")
    );

    // 4. Commit records SQLite provenance entry
    let committed = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Update compute multiplier in src/math.rs and record provenance diff"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);
    let prov_id = committed["committed_files"][0]["provenance_id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("src/math.rs")).unwrap(),
        "pub fn compute(x: i32) -> i32 {\n    x * 10\n}\n"
    );

    // 5. Selective revert restores original file content on disk
    let reverted = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.provenance",
                "arguments": { "action": "revert", "edit_id": prov_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(reverted["reverted"], true);
    assert_eq!(
        std::fs::read_to_string(dir.join("src/math.rs")).unwrap(),
        orig_code
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn aud18_greenfield_skip_and_brownfield_workflow_gates() {
    let rt = runtime();
    rt.start_queue();

    let base = std::env::temp_dir().join(format!(
        "mcp-studio-aud18-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let green_dir = base.join("greenfield");
    let brown_dir = base.join("brownfield");
    std::fs::create_dir_all(&green_dir).unwrap();
    std::fs::create_dir_all(brown_dir.join("src")).unwrap();
    std::fs::write(brown_dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    std::fs::write(brown_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    let (green_ws, brown_ws) = {
        let conn = mcp_studio_core::lock(&rt.db);
        let g = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "aud18-green".into(),
                title: "AUD18 Greenfield".into(),
                description: String::new(),
                project_dir: green_dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "aud18-green".into(),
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
        .id;
        let b = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "aud18-brown".into(),
                title: "AUD18 Brownfield".into(),
                description: String::new(),
                project_dir: brown_dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "aud18-brown".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            101,
        )
        .unwrap()
        .id;
        (g, b)
    };

    // 1. Greenfield workspace requires profiling until completed or skipped.
    let wf_green_0 = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_green_0["current_stage"], "profile_onboarding");
    assert_eq!(wf_green_0["active_profile"]["project_mode"], "greenfield");
    assert_eq!(wf_green_0["active_profile"]["profiling_required"], true);
    assert_eq!(wf_green_0["active_profile"]["profiling_skipped"], false);

    // 1b. Hard gate blocks knowledge.scaffold & plan.create before profiling or confirmed skip.
    let blocked_scaf = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "knowledge.scaffold", "arguments": { "preset": "minimal" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked_scaf.code, "profiling_required");
    assert!(blocked_scaf.message.contains("yes, skip user-profiling"));

    let green_lead = delegate_test_ticket_session(&rt, &green_ws);
    let blocked_plan = rt
        .call_in_workspace_with_session(
            &green_ws,
            "agent-1",
            Some(&green_lead),
            &json!({ "name": "plan.create", "arguments": { "title": "Blocked Plan" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked_plan.code, "profiling_required");

    // 2a. Calling profile.skip without exact confirmation phrase is rejected (`confirmation_required`).
    let unconfirmed = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "profile.skip", "arguments": { "scope": "user", "skipped": true } }),
        )
        .await
        .unwrap_err();
    assert_eq!(unconfirmed.code, "confirmation_required");
    assert!(unconfirmed.message.contains("yes, skip user-profiling"));

    let wrong_phrase = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.skip",
                "arguments": { "scope": "user", "skipped": true, "confirmation": "sure skip it" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_phrase.code, "confirmation_required");

    // 2b. Confirmed user-profiling skip unlocks user profiling, while project profiling still blocks.
    let skip_user = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.skip",
                "arguments": {
                    "scope": "user",
                    "skipped": true,
                    "confirmation": "yes, skip user-profiling"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(skip_user["user_profile_skipped"], true);
    assert_eq!(skip_user["profiling_skipped"], false);

    let wf_after_user_skip = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_after_user_skip["current_stage"], "profile_onboarding");
    assert_eq!(
        wf_after_user_skip["active_profile"]["user_profiling_required"],
        false
    );
    assert_eq!(
        wf_after_user_skip["active_profile"]["project_profiling_required"],
        true
    );
    assert_eq!(
        wf_after_user_skip["next_recommended_action"]["tool"],
        "profile.set_project"
    );

    // 2c. Fresh (greenfield) project profiling is MANDATORY and CANNOT be skipped.
    let skip_green_proj = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.skip",
                "arguments": {
                    "scope": "project",
                    "skipped": true,
                    "confirmation": "yes, skip project-profiling"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(skip_green_proj.code, "profiling_mandatory");

    // 2d. profile.set_project enforces user_confirmed=true and confidence_score >= 80.
    let unconfirmed_proj = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "confidence_score": 90
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(unconfirmed_proj.code, "confirmation_required");

    let low_conf_proj = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "user_confirmed": true,
                    "confidence_score": 75
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(low_conf_proj.code, "alignment_gate_failed");

    // 2e. Saving project profile with user_confirmed=true & confidence_score>=80 unlocks bootstrap_knowledge.
    let saved_green_proj = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "principles": ["KISS", "YAGNI"],
                    "user_confirmed": true,
                    "confidence_score": 85
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(saved_green_proj["saved"], true);
    assert_eq!(saved_green_proj["confidence_score"], 85);

    let wf_green_1 = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_green_1["current_stage"], "bootstrap_knowledge");
    assert_eq!(wf_green_1["active_profile"]["profiling_required"], false);

    // Re-enabling user profiling restores profile_onboarding on greenfield.
    rt.call_in_workspace(
        &green_ws,
        "agent-1",
        &json!({ "name": "profile.skip", "arguments": { "scope": "user", "skipped": false } }),
    )
    .await
    .unwrap();
    let wf_green_2 = rt
        .call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_green_2["current_stage"], "profile_onboarding");
    assert_eq!(
        wf_green_2["active_profile"]["user_profiling_required"],
        true
    );

    // 3. Existing (brownfield) workspace requires project profiling alignment (>= 80% & user_confirmed)
    //    after studying .knowledges/ and asking permission to study sources, before planning/tickets.
    let wf_brown_0 = rt
        .call_in_workspace(
            &brown_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_brown_0["current_stage"], "profile_onboarding");
    assert_eq!(wf_brown_0["active_profile"]["project_mode"], "brownfield");
    assert_eq!(
        wf_brown_0["active_profile"]["user_profiling_required"],
        false
    );
    assert_eq!(
        wf_brown_0["active_profile"]["project_profiling_required"],
        true
    );
    assert_eq!(
        wf_brown_0["next_recommended_action"]["tool"],
        "profile.set_project"
    );
    assert!(
        wf_brown_0["next_recommended_action"]["reason"]
            .as_str()
            .unwrap()
            .contains("permission")
    );

    // Brownfield blocks plan.create until project profiling is saved (or explicitly skipped).
    let brown_lead = delegate_test_ticket_session(&rt, &brown_ws);
    let blocked_brown_plan = rt
        .call_in_workspace_with_session(
            &brown_ws,
            "agent-1",
            Some(&brown_lead),
            &json!({ "name": "plan.create", "arguments": { "title": "Brownfield Blocked Plan" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked_brown_plan.code, "profiling_required");

    // Brownfield profile.set_project also enforces user_confirmed & >= 80% confidence.
    let brown_low = rt
        .call_in_workspace(
            &brown_ws,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "user_confirmed": true,
                    "confidence_score": 79
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(brown_low.code, "alignment_gate_failed");

    let brown_saved = rt
        .call_in_workspace(
            &brown_ws,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "principles": ["KISS", "SRP"],
                    "user_confirmed": true,
                    "confidence_score": 80
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(brown_saved["saved"], true);
    assert_eq!(brown_saved["project_mode"], "brownfield");

    let wf_brown_1 = rt
        .call_in_workspace(
            &brown_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_brown_1["current_stage"], "bootstrap_knowledge");
    assert_eq!(
        wf_brown_1["next_recommended_action"]["tool"],
        "knowledge.scaffold"
    );

    // Writing a feature PRD in .knowledges/features/ satisfies tier1_ready -> transitions to planning.
    std::fs::create_dir_all(brown_dir.join(".knowledges/features")).unwrap();
    std::fs::write(
        brown_dir.join(".knowledges/features/billing_prd.md"),
        "# Billing — PRD\n",
    )
    .unwrap();
    let wf_brown_2 = rt
        .call_in_workspace(
            &brown_ws,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_brown_2["current_stage"], "planning");
    assert_eq!(wf_brown_2["knowledge"]["tier1_ready"], true);
    assert_eq!(wf_brown_2["next_recommended_action"]["tool"], "plan.create");

    std::fs::remove_dir_all(&base).ok();
}

#[tokio::test]
async fn aud17_readonly_tools_exclusions_nonblocking_index_and_buffer_rules() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-aud17-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj.join("dist")).unwrap();
    std::fs::create_dir_all(proj.join("secrets")).unwrap();
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();

    std::fs::write(
        proj.join(".gitignore"),
        "ignored_by_git/
*.bak
",
    )
    .unwrap();
    std::fs::create_dir_all(proj.join("ignored_by_git")).unwrap();
    std::fs::write(
        proj.join("ignored_by_git/hidden.rs"),
        "pub fn hidden_git() {}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/backup.bak"),
        "old backup
",
    )
    .unwrap();
    std::fs::write(
        proj.join("dist/bundle.js"),
        "function distBundle() {}
",
    )
    .unwrap();
    std::fs::write(
        proj.join("secrets/token.txt"),
        "SUPER_SECRET_TOKEN
",
    )
    .unwrap();
    std::fs::write(
        proj.join(".knowledges/docs/arch.md"),
        "# Arch
",
    )
    .unwrap();

    let lib_src = concat!(
        "use std::fmt;
",
        "
",
        "pub fn alpha(x: i32) -> i32 {
",
        "    x + 1
",
        "}
",
        "
",
        "pub fn beta(y: i32) -> i32 {
",
        "    y * 2
",
        "}
",
    );
    std::fs::write(proj.join("src/lib.rs"), lib_src).unwrap();

    // Large text file to test chunk/streaming reads (> 600 bytes)
    let mut big_text = String::new();
    for i in 1..=30 {
        big_text.push_str(&format!(
            "line-{i:02}: the quick brown fox jumps over lazy dog
"
        ));
    }
    std::fs::write(proj.join("src/notes.txt"), &big_text).unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "aud17-ws".into(),
                title: "AUD17 Brownfield WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "aud17-ws".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: r#"["secrets/","dist"]"#.into(),
            },
            100,
        )
        .unwrap()
        .id
    };

    // 1. file.list respects workspace read exclusions & .gitignore
    let listed = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "file.list", "arguments": { "recursive": true } }),
        )
        .await
        .unwrap();
    let entry_paths: Vec<&str> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(entry_paths.contains(&"src/lib.rs"));
    assert!(entry_paths.contains(&"src/notes.txt"));
    assert!(!entry_paths.iter().any(|p| p.contains("secrets/")));
    assert!(!entry_paths.iter().any(|p| p.contains("dist/")));
    assert!(!entry_paths.iter().any(|p| p.contains("ignored_by_git")));
    assert!(!entry_paths.iter().any(|p| p.ends_with(".bak")));

    // 2. file.read supports full, range, and streamable chunk modes
    let read_full = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "file.read", "arguments": { "path": "src/lib.rs", "mode": "full" } }),
        )
        .await
        .unwrap();
    assert_eq!(read_full["mode"], "full");
    assert_eq!(read_full["truncated"], false);
    assert_eq!(read_full["content"], lib_src);

    let read_range = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({
                    "name": "file.read",
                    "arguments": { "path": "src/lib.rs", "mode": "range", "start_line": 3, "end_line": 5 }
                }),
            )
            .await
            .unwrap();
    assert_eq!(read_range["mode"], "range");
    assert_eq!(read_range["start_line"], 3);
    assert_eq!(read_range["end_line"], 5);
    assert!(
        read_range["content"]
            .as_str()
            .unwrap()
            .contains("pub fn alpha")
    );
    assert!(
        !read_range["content"]
            .as_str()
            .unwrap()
            .contains("pub fn beta")
    );

    let mut reassembled = String::new();
    let mut cursor = 0u64;
    loop {
        let chunk = rt
                .call_in_workspace(
                    &ws_id,
                    "worker-1",
                    &json!({
                        "name": "file.read",
                        "arguments": { "path": "src/notes.txt", "mode": "chunk", "cursor": cursor, "chunk_bytes": 256 }
                    }),
                )
                .await
                .unwrap();
        assert_eq!(chunk["mode"], "chunk");
        reassembled.push_str(chunk["content"].as_str().unwrap());
        if chunk["has_more"] == json!(true) {
            cursor = chunk["next_cursor"].as_u64().unwrap();
        } else {
            break;
        }
    }
    assert_eq!(reassembled, big_text);

    // Read exclusions block direct file.read
    let denied_secret = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "file.read", "arguments": { "path": "secrets/token.txt" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_secret.code, "scope_denied");

    let denied_git = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "file.read", "arguments": { "path": "ignored_by_git/hidden.rs" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_git.code, "scope_denied");

    // 3. code.grep finds matches with context while honoring read exclusions
    let grep_ok = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({
                "name": "code.grep",
                "arguments": { "pattern": "pub fn (alpha|beta)", "regex": true, "context_lines": 1 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(grep_ok["total_matches"], 2);
    assert!(grep_ok["matches"][0]["after"].as_array().is_some());

    let grep_secret = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "code.grep", "arguments": { "pattern": "SUPER_SECRET_TOKEN" } }),
        )
        .await
        .unwrap();
    assert_eq!(grep_secret["total_matches"], 0);

    // 4. Non-blocking workspace symbol index skips .gitignore & build/vendor dirs
    let sym_ok = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "symbol.find", "arguments": { "name": "alpha" } }),
        )
        .await
        .unwrap();
    assert_eq!(sym_ok["found"], true);

    let sym_hidden = rt
        .call_in_workspace(
            &ws_id,
            "worker-1",
            &json!({ "name": "symbol.find", "arguments": { "name": "hidden_git" } }),
        )
        .await
        .unwrap();
    assert_eq!(sym_hidden["found"], false);

    seed_test_project_profile(&proj);

    // 5. buffer.open optional expires_in_ms (default 10m) & symbol-scoped buffer.patch rules
    let sid = "17171717-1111-4222-8333-444444444444";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("lead-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
    }
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Update alpha symbol",
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "alpha" }],
                    "knowledge_refs": [".knowledges/docs/arch.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();

    rt.call_in_workspace_with_session(
        &ws_id,
        "lead-1",
        Some(sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();

    // Open without expires_in_ms -> uses DEFAULT_VIRTUAL_SESSION_TTL_MS (600_000 ms)
    let opened = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": tid, "path": "src/lib.rs" }
            }),
        )
        .await
        .unwrap();
    assert!(opened["expires_at_ms"].as_i64().unwrap() > now_ms() + 300_000);

    // Patch top import/preamble on a symbol-scoped ticket -> ALLOWED
    let patch_import = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/lib.rs",
                    "target": "use std::fmt;",
                    "replacement": "use std::fmt;
            use std::io;"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(patch_import["edit_count"], 1);

    // Patch inside target symbol `alpha` -> ALLOWED
    let patch_alpha = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/lib.rs",
                    "target": "x + 1",
                    "replacement": "x + 10"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(patch_alpha["edit_count"], 2);

    // Patch outside target symbol (`beta`) -> REJECTED
    let patch_beta = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/lib.rs",
                    "target": "y * 2",
                    "replacement": "y * 3"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(patch_beta.code, "buffer_error");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn custom_knowledge_dir_mcp_workflow_and_virtual_editor_guard() {
    let rt = runtime();
    rt.start_queue();
    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_custom_kdir_mcp_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join("src/lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();

    let ws_id = {
        let conn = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            conn.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("custom-specs-{}", short_id()),
                title: "Custom Specs WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "custom-specs".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::workspaces::update(
            conn.conn(),
            &ws.id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                knowledge_dir: Some(".specs".into()),
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
        ws.id
    };

    let sid = delegate_test_ticket_session(&rt, &ws_id);
    {
        let conn = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws_id,
            &sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    }

    // 1. profile.set_project writes into `.specs/project-profile.md` (not `.knowledges/`)
    let saved = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "principles": ["KISS", "SRP"],
                    "user_confirmed": true,
                    "confidence_score": 90
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(saved["path"], ".specs/project-profile.md");
    assert!(proj.join(".specs/project-profile.md").is_file());
    assert!(!proj.join(".knowledges").exists());

    // 2. knowledge.scaffold writes under `.specs/`
    let scaf = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "knowledge.scaffold",
                "arguments": { "preset": "minimal", "project_name": "Custom Specs" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(scaf["knowledge_dir"], ".specs");
    assert!(proj.join(".specs/docs/architecture.md").is_file());

    // 3. workflow.status reports `knowledge_dir: ".specs"` and ready tiers
    let wf = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf["knowledge_dir"], ".specs");
    assert_eq!(wf["knowledge"]["project_profile_ready"], true);
    assert_eq!(wf["knowledge"]["tier1_ready"], true);

    // 4. ticket.create rejects `.specs/...` as a code target (`scope_denied`) and rejects wrong prefix `.knowledges/...`
    let bad_target = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Illegal specs edit",
                    "files": [{ "op": "update", "path": ".specs/docs/architecture.md" }],
                    "knowledge_refs": [".specs/docs/architecture.md"]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_target.code, "scope_denied");

    let bad_ref = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Wrong ref prefix",
                    "files": [{ "op": "update", "path": "src/lib.rs" }],
                    "knowledge_refs": [".knowledges/docs/architecture.md"]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ref.code, "invalid_params");

    // 5. ticket.create succeeds with `.specs/docs/architecture.md` and `buffer.open` blocks `.specs/...`
    let ok_ticket = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Update ping helper",
                    "files": [{ "op": "update", "path": "src/lib.rs" }],
                    "knowledge_refs": [".specs/docs/architecture.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = ok_ticket["ticket_id"].as_str().unwrap().to_string();

    let blocked_buf = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": tid, "path": ".specs/docs/architecture.md" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked_buf.code, "scope_denied");

    std::fs::remove_dir_all(&proj).ok();
}

#[test]
fn aud_t6_02_tool_registry_schema_idempotency_and_cross_ws_parity() {
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    let session_prop = json!({ "type": ["string", "null"] });
    for def in TOOLS {
        assert!(
            seen.insert(def.name),
            "duplicate tool name registered in TOOLS: {}",
            def.name
        );
        let schema = crate::mcp_guides::tool_input_schema(def.name, session_prop.clone());
        assert_eq!(
            schema.get("type").and_then(|v| v.as_str()),
            Some("object"),
            "tool '{}' must expose an object inputSchema",
            def.name
        );
        assert!(
            schema
                .get("properties")
                .and_then(|v| v.as_object())
                .is_some(),
            "tool '{}' must expose properties object in inputSchema",
            def.name
        );
    }

    // Every cross-workspace read tool must exist in TOOLS and be marked idempotent.
    for tool in mcp_studio_core::policy::CROSS_WORKSPACE_READ_TOOLS {
        assert!(
            seen.contains(*tool),
            "CROSS_WORKSPACE_READ_TOOLS contains unregistered tool '{tool}'"
        );
        assert!(
            mcp_studio_core::queue::is_tool_idempotent(tool),
            "CROSS_WORKSPACE_READ_TOOLS entry '{tool}' must be idempotent"
        );
    }

    // Canonical read-only tools must be idempotent; mutating & stale/removed names must not.
    for expected_idem in [
        "workflow.status",
        "profile.get",
        "ticket.read",
        "plan.read",
        "cmd.list",
        "cmd.status",
        "gh.pr_list",
        "gh.actions_list",
        "symbol.list",
        "symbol.references",
    ] {
        assert!(seen.contains(expected_idem), "missing tool {expected_idem}");
        assert!(
            mcp_studio_core::queue::is_tool_idempotent(expected_idem),
            "expected '{expected_idem}' to be idempotent"
        );
    }
    for expected_non_idem in [
        "ticket.create",
        "buffer.commit",
        "cmd.exec",
        "git.push",
        "gh.pr_create",
        "knowledge.write",
        "ticket.get",
        "plan.get",
        "gh.pr.list",
        "code.symbol",
    ] {
        assert!(
            !mcp_studio_core::queue::is_tool_idempotent(expected_non_idem),
            "'{expected_non_idem}' must not be marked idempotent"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t29_4_claim_reclaim_retry_80_pct_cap_and_l3_release_priority() {
    use mcp_studio_core::resources::{ClaimPriority, HostMetricsSnapshot, PressureLevel};

    const MIB: u64 = 1024 * 1024;
    let rt = runtime();

    // Set up workspace project_dir with source files for buffer.open / commit / symbol_index.
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t29-4-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::write(
        proj.join(".knowledges/docs/spec.md"),
        "# Spec\n\nT-29.4 test fixture.\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();
    std::fs::write(proj.join("src/big.txt"), "x".repeat(16_384)).unwrap();

    let ws_id = DEFAULT_WORKSPACE.to_string();
    let sid = "sess-t29-4";
    {
        let conn = mcp_studio_core::lock(&rt.db);
        conn.conn()
            .execute(
                "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                params![proj.to_string_lossy().as_ref(), ws_id],
            )
            .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("t29-4"),
            "2025-06-18",
            3_600_000,
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws_id,
            sid,
            true,
            "user",
            Some("operator"),
            now_ms(),
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            conn.conn(),
            &ws_id,
            true,
            now_ms(),
        )
        .unwrap();
    }
    rt.set_job_command_policy(
        &ws_id,
        mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo"]),
    );

    // Configure 100 MiB effective pool (75 MiB soft, 80 MiB hard, 20 MiB self_rss -> 60 MiB claimable).
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 80 * MIB,
            self_rss_bytes: 20 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(0.0),
            psi_mem_full10: Some(0.0),
            psi_cpu_some10: Some(0.0),
            cpu_cores: 8,
        },
        1_000,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Normal);

    // (a) Claim exceeding 80% triggers single-flight reclaim_for_pressure and succeeds on retry.
    let held_guard = Arc::new(Mutex::new(Some(
        rt.governor
            .try_claim(58 * MIB, ClaimPriority::Interactive)
            .unwrap(),
    )));
    let held_for_hook = Arc::clone(&held_guard);
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hook_hits_ref = Arc::clone(&hook_hits);
    rt.set_control_reclaim_hook(Arc::new(move |_lvl, _now, _shrink| {
        hook_hits_ref.fetch_add(1, Ordering::SeqCst);
        if let Some(g) = mcp_studio_core::lock(&held_for_hook).take() {
            let freed = g.bytes();
            drop(g);
            freed
        } else {
            0
        }
    }));

    let recovered_guard = rt
        .claim_memory(8 * MIB, ClaimPriority::Interactive)
        .await
        .expect("claim must succeed once single-flight reclaim frees 58 MiB");
    assert_eq!(recovered_guard.bytes(), 8 * MIB);
    assert_eq!(hook_hits.load(Ordering::SeqCst), 1);
    assert!(rt.governor.snapshot().reclaim_events_total >= 1);
    drop(recovered_guard);

    // (b) Claim that still exceeds the 80% hard ceiling fails cleanly with memory_pressure + retry_after_ms.
    let over_err = rt
        .claim_memory(70 * MIB, ClaimPriority::Interactive)
        .await
        .unwrap_err();
    assert_eq!(over_err.code, "memory_pressure");
    assert!(over_err.retry_after_ms.unwrap_or(0) > 0);
    assert!(rt.governor.snapshot().claim_rejected_total >= 1);

    // Create & open a ticket while healthy so we can commit/release it under L3 Critical.
    let ticket = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Commit under critical pressure",
                    "files": [{ "op": "update", "path": "src/lib.rs" }],
                    "knowledge_refs": [".knowledges/docs/spec.md"]
                }
            }),
        )
        .await
        .unwrap();
    let tid = ticket["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "ticket.claim",
            "arguments": { "ticket_id": tid }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": tid, "path": "src/lib.rs" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid,
                "path": "src/lib.rs",
                "target": "{ 1 }",
                "replacement": "{ 42 }"
            }
        }),
    )
    .await
    .unwrap();

    // (c) Escalate to L3 Critical (extreme survival_freeze + PSI full10 = 20.0).
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        2_000,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Critical);
    assert!(rt.governor.snapshot().survival_freeze);
    assert_eq!(rt.effective_worker_limit(), 2);

    // Background symbol_index sync & job.start are shed cleanly with memory_pressure.
    let bg_idx_err = rt
        .sync_workspace_index_background(&ws_id, &proj, &[], now_ms())
        .await
        .unwrap_err();
    assert_eq!(bg_idx_err.code, "memory_pressure");
    assert!(bg_idx_err.retry_after_ms.unwrap_or(0) > 0);

    let bg_job_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "job.start",
                "arguments": { "program": "echo", "args": ["shed"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bg_job_err.code, "memory_pressure");
    assert!(bg_job_err.retry_after_ms.unwrap_or(0) > 0);

    // New interactive file.read under survival_freeze is rejected cleanly with memory_pressure.
    let read_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "file.read",
                "arguments": { "path": "src/big.txt" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(read_err.code, "memory_pressure");
    assert!(read_err.retry_after_ms.unwrap_or(0) > 0);

    // Release-priority `buffer.commit` and `ticket.release` MUST STILL SUCCEED under L3 Critical!
    let commit_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Commit ping response under L3 critical survival floor release priority"
                }
            }),
        )
        .await
        .expect("buffer.commit must succeed under L3 Critical");
    assert_eq!(commit_ok["committed"], true);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/lib.rs")).unwrap(),
        "pub fn ping() -> i32 { 42 }\n"
    );

    let rel_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.release",
                "arguments": { "ticket_id": tid }
            }),
        )
        .await
        .expect("ticket.release must succeed under L3 Critical");
    assert_eq!(rel_ok["state"], "open");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn plan_c_mcp_hold_extend_under_review_and_priority_steering() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!("mcp-plan-c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
    )
    .unwrap();
    seed_test_project_profile(&proj);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-planc-{}", std::process::id()),
                title: "Plan C WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-planc".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };

    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = "sess-plan-c-w1".to_string();
    let worker2_sid = "sess-plan-c-w2".to_string();
    let ts_now = now_ms();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-sess"),
            "2025-06-18",
            3_600_000,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker2_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-2-sess"),
            "2025-06-18",
            3_600_000,
            ts_now,
        )
        .unwrap();
    }

    // 1. Worker submits emergency request -> 3-min window -> Lead calls ticket.review_request -> under_review
    let req = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Beta bug",
                    "reason": "beta returns wrong value",
                    "urgency": "emergency",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "beta" }]
                }
            }),
        )
        .await
        .unwrap();
    let req_id = req["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(req["review_window_ms"], 180_000);

    let rev = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.review_request",
                "arguments": { "ticket_id": req_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rev["state"], "under_review");
    assert_eq!(rev["emergency_at"], Value::Null);

    // Rejecting as `duplicate_resolved` without applied provenance fails
    let dup_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.reject_request",
                "arguments": { "ticket_id": req_id, "reason": "duplicate_resolved" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, "duplicate_not_applied");

    // Approve under_review ticket
    let app = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.approve_request",
                "arguments": { "ticket_id": req_id, "open_to_others": true }
            }),
        )
        .await
        .unwrap();
    assert_eq!(app["state"], "open");

    // 2. Priority steering: steer req_id to worker2_sid -> worker sees ready_to_claim empty, worker2 sees my_priority
    rt.call_in_workspace_with_session(
        &ws_id,
        "lead",
        Some(&lead_sid),
        &json!({
            "name": "ticket.set_priority",
            "arguments": { "ticket_id": req_id, "priority_session_id": worker2_sid }
        }),
    )
    .await
    .unwrap();
    let w1_ws = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert!(
        w1_ws["tickets"]["my_priority"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        w1_ws["tickets"]["ready_to_claim"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let w2_ws = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(w2_ws["tickets"]["my_priority"].as_array().unwrap().len(), 1);
    assert_eq!(w2_ws["next_recommended_action"]["tool"], "ticket.claim");

    // 3. Worker-2 claims, opens buffer, patches, then claim expires -> enters hold -> extends once -> commits!
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-2",
        Some(&worker2_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": req_id } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-2",
        Some(&worker2_sid),
        &json!({
            "name": "ticket.update",
            "arguments": { "ticket_id": req_id, "state": "in_progress" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-2",
        Some(&worker2_sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": req_id, "path": "src/lib.rs", "expires_in_ms": 180_000 }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-2",
        Some(&worker2_sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": req_id,
                "path": "src/lib.rs",
                "target": "pub fn beta() -> i32 { 2 }",
                "replacement": "pub fn beta() -> i32 { 20 }"
            }
        }),
    )
    .await
    .unwrap();

    // Simulate 3-min window elapsing -> janitor puts ticket on hold (buffer NOT frozen)
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute(
                "UPDATE tickets SET claim_expires_at = 1 WHERE workspace_id = ?1 AND id = ?2",
                params![&ws_id, &req_id],
            )
            .unwrap();
    }
    rt.run_janitor_tick(now_ms()).unwrap();

    let held_status = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(
        held_status["next_recommended_action"]["tool"],
        "ticket.extend_claim"
    );

    let patch_held = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": req_id,
                    "path": "src/lib.rs",
                    "target": "20",
                    "replacement": "21"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(patch_held.code, "claim_on_hold");

    // Extend once (max 10 min) -> second extend rejected -> buffer commit succeeds with held edits!
    let ext_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "ticket.extend_claim",
                "arguments": { "ticket_id": req_id, "extend_ms": 600_000 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ext_ok["claim_extended_count"], 1);

    let ext_2nd = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "ticket.extend_claim",
                "arguments": { "ticket_id": req_id, "extend_ms": 60_000 }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(ext_2nd.code, "claim_extend_exhausted");

    let commit_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": req_id,
                    "comment": "Update beta return value after claim hold extension and priority steering"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commit_ok["committed"], true);
    assert!(
        std::fs::read_to_string(proj.join("src/lib.rs"))
            .unwrap()
            .contains("pub fn beta() -> i32 { 20 }")
    );

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn i2_plan_a_unified_stitch_replace_guard_and_discard_recovery() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_i2_plan_a_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan A\n").unwrap();
    std::fs::write(
        proj.join("src/multi.rs"),
        "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\npub fn three() -> i32 { 3 }\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/target.rs"), "pub fn orig() -> i32 { 0 }\n").unwrap();
    seed_test_project_profile(&proj);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-plana-{}", std::process::id()),
                title: "Plan A WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-plana".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };
    let sid = delegate_test_ticket_session(&rt, &ws_id);

    // 1. I2-A.1: Three sequential length-shifting patches -> buffer.preview == disk bytes after commit.
    let t_multi = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Multi-patch parity",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/multi.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_multi } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_multi, "path": "src/multi.rs" } }),
        )
        .await
        .unwrap();
    for (old, new) in [
        ("{ 1 }", "{ 100001 }"),
        ("{ 2 }", "{ 200002 }"),
        ("{ 3 }", "{ 300003 }"),
    ] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_multi,
                    "path": "src/multi.rs",
                    "target": old,
                    "replacement": new
                }
            }),
        )
        .await
        .unwrap();
    }
    let multi_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_multi, "path": "src/multi.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
    let multi_commit = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": t_multi,
                    "comment": "Verify multi-patch stitch parity across length-shifting edits in src/multi.rs"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(multi_commit["committed"], true);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/multi.rs")).unwrap(),
        multi_preview
    );

    // 2. I2-A.2: patch(start=0, end=0) rejected on non-empty update buffer without corrupting content,
    //    while mode="replace" and omitted start/end replace the entire file cleanly.
    let t_rep = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Whole-file replace and prepend guard",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/target.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_rep } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
        )
        .await
        .unwrap();

    let guard_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_rep,
                    "path": "src/target.rs",
                    "start": 0,
                    "end": 0,
                    "replacement": "pub fn fresh() -> i32 { 9 }\n"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(guard_err.code, "buffer_error");
    assert!(guard_err.message.contains("refusing to prepend"));

    let after_guard_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
    assert_eq!(after_guard_preview, "pub fn orig() -> i32 { 0 }\n");

    // Explicit mode='replace' replaces cleanly without prepending.
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_rep,
                "path": "src/target.rs",
                "mode": "replace",
                "replacement": "pub fn fresh_v1() -> i32 { 9 }\n"
            }
        }),
    )
    .await
    .unwrap();

    // Omitting start/end/target also performs whole-file replacement cleanly.
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_rep,
                "path": "src/target.rs",
                "replacement": "pub fn fresh_v2() -> i32 { 99 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let rep_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
    assert_eq!(rep_preview, "pub fn fresh_v2() -> i32 { 99 }\n");
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({
            "name": "buffer.commit",
            "arguments": {
                "ticket_id": t_rep,
                "comment": "Replace target.rs implementation with fresh_v2 after prepend guard check",
                "split_mappings": [{
                    "from_path": "src/target.rs",
                    "from_symbol": "orig",
                    "to_path": "src/target.rs",
                    "to_symbol": "fresh_v2"
                }]
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(proj.join("src/target.rs")).unwrap(),
        "pub fn fresh_v2() -> i32 { 99 }\n"
    );

    // 3. I2-A.3: preflight fail -> buffer.discard -> reopen -> re-patch -> commit succeeds without first-committer-wins.
    let t_rec = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Preflight fail discard recovery",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/created_recover.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_rec } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_rec,
                "path": "src/created_recover.rs",
                "replacement": "pub fn broken( -> {\n"
            }
        }),
    )
    .await
    .unwrap();
    let pf_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": t_rec,
                    "comment": "Attempt committing broken syntax to verify preflight rollback recovery"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(pf_err.code, "commit_failed");
    assert!(pf_err.message.contains("preflight failed"));

    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.discard", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": t_rec,
                "path": "src/created_recover.rs",
                "replacement": "pub fn recovered() -> i32 { 7 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let rec_commit = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": t_rec,
                    "comment": "Commit valid recovered function after discarding failed preflight buffer"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rec_commit["committed"], true);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/created_recover.rs")).unwrap(),
        "pub fn recovered() -> i32 { 7 }\n"
    );

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn i2_b_go_preflight_skip_flag_and_go_checker_with_import_cycle_and_tests() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-i2-b-go-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan B Test\n").unwrap();
    seed_test_project_profile(&proj);
    std::fs::create_dir_all(proj.join("pkg")).unwrap();
    std::fs::write(proj.join("go.mod"), "module example.com/i2b\n\ngo 1.22\n").unwrap();
    std::fs::write(
        proj.join("pkg/math.go"),
        "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
    )
    .unwrap();
    std::fs::write(
            proj.join("pkg/math_test.go"),
            "package pkg\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n",
        )
        .unwrap();

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-planb-{}", std::process::id()),
                title: "I2-B Go Workspace".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-planb".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };
    let sid = delegate_test_ticket_session(&rt, &ws_id);
    let ws_id = ws_id.as_str();
    let sid = sid.as_str();

    // 1. I2-B.1 & I2-B.2: broken Go file is still rejected when `check_diagnostics: false`
    //    (error reports tree-sitter-go version + gofmt -e), and only bypasses syntax gate
    //    when `skip_syntax_preflight: true` is passed explicitly.
    let tid = rt
        .call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Edit Go file",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "pkg/broken.go" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();

    rt.call_in_workspace_with_session(
        ws_id,
        "agent-go",
        Some(sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "pkg/broken.go" } }),
        )
        .await
        .unwrap();
    rt.call_in_workspace_with_session(
        ws_id,
        "agent-go",
        Some(sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid,
                "path": "pkg/broken.go",
                "replacement": "package pkg\n\nfunc Broken( {\n"
            }
        }),
    )
    .await
    .unwrap();

    let err = rt
        .call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Verify tree-sitter-go and gofmt syntax preflight rejection on pkg/broken.go",
                    "check_diagnostics": false
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "commit_failed");
    assert!(
        err.message.contains("tree-sitter-go v"),
        "syntax error must report tree-sitter-go version: {}",
        err.message
    );
    assert!(
        err.message.contains("gofmt -e"),
        "syntax error must include gofmt -e verification: {}",
        err.message
    );
    assert!(!proj.join("pkg/broken.go").exists());

    // Explicit `skip_syntax_preflight: true` overrides the syntax gate independently of `check_diagnostics`.
    let skipped = rt
        .call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Verify skip_syntax_preflight override writes pkg/broken.go independently",
                    "check_diagnostics": false,
                    "skip_syntax_preflight": true
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(skipped["committed"], true);
    assert_eq!(skipped["syntax_preflight_skipped"], true);
    assert!(proj.join("pkg/broken.go").exists());
    std::fs::remove_file(proj.join("pkg/broken.go")).unwrap();

    // 2. I2-B.3: Clean Go workspace with `checker: "auto"` + `run_tests: true` runs go build,
    //    go vet, and `go test ./...` via background job integration.
    let clean_check = rt
        .call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "ticket.check",
                "arguments": {
                    "checker": "auto",
                    "run_tests": true,
                    "max_wait_ms": 15000
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(clean_check["diagnostic_summary"]["checker"], "go");
    assert_eq!(clean_check["diagnostic_summary"]["errors"], 0);
    assert_eq!(clean_check["test_job"]["status"], "succeeded");
    assert_eq!(clean_check["test_job"]["exit_code"], 0);

    // 3. I2-B.3: Cross-file type error maps to enclosing Go symbol via `checker: "go"`.
    std::fs::write(
        proj.join("pkg/caller.go"),
        "package pkg\n\nfunc BadCaller() int {\n\treturn Add(\"wrong\", 2)\n}\n",
    )
    .unwrap();
    let type_check = rt
        .call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "ticket.check",
                "arguments": {
                    "checker": "go",
                    "run_tests": true
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(type_check["diagnostic_summary"]["checker"], "go");
    assert!(type_check["diagnostic_summary"]["errors"].as_u64().unwrap() >= 1);
    assert_eq!(type_check["diagnostics"][0]["file"], "pkg/caller.go");
    assert_eq!(type_check["diagnostics"][0]["symbol"], "BadCaller");
    assert_eq!(type_check["test_job"]["skipped"], true);
    std::fs::remove_file(proj.join("pkg/caller.go")).unwrap();

    // 4. I2-B.3: Cross-package import cycle detected under both `checker: "auto"` and `checker: "go"`.
    std::fs::create_dir_all(proj.join("cyca")).unwrap();
    std::fs::create_dir_all(proj.join("cycb")).unwrap();
    std::fs::write(
        proj.join("cyca/a.go"),
        "package cyca\nimport \"example.com/i2b/cycb\"\nfunc A() int { return cycb.B() }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("cycb/b.go"),
        "package cycb\nimport \"example.com/i2b/cyca\"\nfunc B() int { return cyca.A() }\n",
    )
    .unwrap();

    for checker in ["auto", "go"] {
        let cyc_check = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "ticket.check",
                    "arguments": { "checker": checker }
                }),
            )
            .await
            .unwrap();
        assert_eq!(cyc_check["diagnostic_summary"]["checker"], "go");
        assert!(cyc_check["diagnostic_summary"]["errors"].as_u64().unwrap() >= 1);
        let has_cycle = cyc_check["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "import_cycle");
        assert!(
            has_cycle,
            "checker={checker} must report import_cycle diagnostic: {cyc_check}"
        );
    }

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn t37_2_manifest_env_knowledge_read_and_capability_claiming() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_t37_2_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join(".knowledges/threat.md"), "# Threat Model\n").unwrap();
    std::fs::write(proj.join("src/xs.rs"), "pub fn xs() -> bool { true }\n").unwrap();
    std::fs::write(proj.join("src/sec.rs"), "pub fn sec() -> bool { true }\n").unwrap();
    std::fs::write(proj.join("src/wave.rs"), "pub fn wave() -> bool { true }\n").unwrap();
    seed_test_project_profile(&proj);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t37-2-{}", std::process::id()),
                title: "T37.2 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t37-2".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        mcp_studio_storage::capability::set_workspace_policy(
            db.conn(),
            &ws.id,
            &mcp_studio_core::capability::WorkspaceCapabilityPolicy {
                on_prem_providers: vec!["local-vllm".into()],
                on_prem_endpoint_prefixes: vec!["https://vllm.local".into()],
                on_prem_credential_tags: vec!["corp-vllm".into()],
                ..mcp_studio_core::capability::WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("operator"),
            100,
        )
        .unwrap();
        ws.id
    };

    let planner_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    let worker2_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    {
        let db = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        for (sid, agent) in [(&worker_sid, "worker-1"), (&worker2_sid, "worker-2")] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                &ws_id,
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

    // 1. Planner creates XS (default), S (strict on_prem + expertise + env), and L (planner-only) tickets.
    let t_xs = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&planner_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Quick docs fix",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/xs.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let t_xs_id = t_xs["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(t_xs["effort_estimate"], "xs");

    let t_s = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&planner_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Security hardening",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/sec.rs" }],
                    "effort_estimate": "s",
                    "min_context": 100000,
                    "min_reasoning": "high",
                    "provider_policy": "on_prem_only",
                    "expertise_refs": [".knowledges/threat.md"],
                    "env_requirements": ["mlock"],
                    "completion_proof": "cargo test --workspace"
                }
            }),
        )
        .await
        .unwrap();
    let t_s_id = t_s["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(t_s["effort_estimate"], "s");
    assert_eq!(t_s["provider_policy"], "on_prem_only");
    assert_eq!(t_s["expertise_refs"], json!([".knowledges/threat.md"]));
    assert_eq!(t_s["env_requirements"], json!(["mlock"]));

    let t_l = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&planner_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Wave refactor",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/wave.rs" }],
                    "effort_estimate": "l"
                }
            }),
        )
        .await
        .unwrap();
    let t_l_id = t_l["ticket_id"].as_str().unwrap().to_string();

    // ticket.list and ticket.read expose F37 metadata.
    let list = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.list", "arguments": {} }),
        )
        .await
        .unwrap();
    let listed_s = list
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == t_s_id)
        .unwrap();
    assert_eq!(listed_s["min_context"], 100000);
    assert_eq!(listed_s["min_reasoning"], "high");

    let read_s = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.read", "arguments": { "ticket_id": t_s_id } }),
        )
        .await
        .unwrap();
    assert_eq!(read_s["completion_proof"], "cargo test --workspace");

    // 2. Worker registers manifest with spoofed on_prem + cheap cloud + mid verified on_prem + frontier verified on_prem.
    let manifest_resp = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "session.set_manifest",
                "arguments": {
                    "available_window": "30min",
                    "models": [
                        {
                            "model_entry_key": "spoofed-local",
                            "model_name": "fake-local",
                            "provider": "other-cloud",
                            "family": "fake",
                            "effort": "xhigh",
                            "context_window": 200000,
                            "cost_class": "free",
                            "privacy": "on_prem",
                            "endpoint_hint": "https://vllm.local.spoofed/v1",
                            "verified_on_prem": true
                        },
                        {
                            "model_entry_key": "cheap-cloud",
                            "model_name": "mini",
                            "provider": "cloud-a",
                            "family": "mini",
                            "effort": "low",
                            "context_window": 64000,
                            "cost_class": "low",
                            "privacy": "cloud"
                        },
                        {
                            "model_entry_key": "verified-mid",
                            "model_name": "hermes-70b",
                            "provider": "local-vllm",
                            "family": "hermes",
                            "raw_effort": "thinking_budget:8192",
                            "context_window": 128000,
                            "cost_class": "low",
                            "privacy": "on_prem"
                        },
                        {
                            "model_entry_key": "verified-frontier",
                            "model_name": "hermes-405b",
                            "provider": "local-vllm",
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
    let saved_models = manifest_resp["models"].as_array().unwrap();
    assert_eq!(
        saved_models
            .iter()
            .find(|m| m["model_entry_key"] == "spoofed-local")
            .unwrap()["verified_on_prem"],
        false
    );
    assert_eq!(
        saved_models
            .iter()
            .find(|m| m["model_entry_key"] == "verified-mid")
            .unwrap()["verified_on_prem"],
        true
    );
    assert_eq!(
        saved_models
            .iter()
            .find(|m| m["model_entry_key"] == "verified-mid")
            .unwrap()["effort"],
        "high"
    );

    // 3. Claim on t_s before reading expertise_ref and reporting env -> capability_rejected.
    let rej = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej.code, "capability_rejected");
    let rej_list = rej.data.as_ref().unwrap()["rejections"].as_array().unwrap();
    assert!(
        rej_list
            .iter()
            .any(|r| r["code"] == "missing_expertise_read"),
        "expected missing_expertise_read in {rej_list:?}"
    );
    assert!(
        rej_list
            .iter()
            .any(|r| r["code"] == "missing_env_requirement"),
        "expected missing_env_requirement in {rej_list:?}"
    );

    // 4. Worker reports env + reads expertise via knowledge.read -> auto-picks cheapest verified on_prem model.
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-1",
        Some(&worker_sid),
        &json!({
            "name": "session.set_env_report",
            "arguments": { "env_report": { "mlock": true } }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-1",
        Some(&worker_sid),
        &json!({ "name": "knowledge.read", "arguments": { "path": "threat.md" } }),
    )
    .await
    .unwrap();

    let before_s = now_ms();
    let claim_s = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
        )
        .await
        .unwrap();
    assert_eq!(claim_s["state"], "claimed");
    assert_eq!(claim_s["selected_model_key"], "verified-mid");
    let s_exp = claim_s["claim_expires_at"].as_i64().unwrap();
    assert!(
        s_exp >= before_s + mcp_studio_core::capability::DEFAULT_S_CLAIM_WINDOW_MS - 1_000,
        "expected ~30m lease for effort=s, got delta {}",
        s_exp - before_s
    );

    // 5. Release and test model_override (valid override succeeds, spoofed override rejects).
    rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.release", "arguments": { "ticket_id": t_s_id, "reason": "test override" } }),
        )
        .await
        .unwrap();
    let bad_ov = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "ticket.claim",
                "arguments": { "ticket_id": t_s_id, "model_override": "spoofed-local" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ov.code, "capability_rejected");

    let ok_ov = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "ticket.claim",
                "arguments": { "ticket_id": t_s_id, "model_override": "verified-frontier" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok_ov["selected_model_key"], "verified-frontier");

    // 6. file.read on .knowledges/plan.md records session_knowledge_reads for worker2,
    //    and claiming XS grants 3-minute lease.
    rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "file.read", "arguments": { "path": "./.knowledges/plan.md", "mode": "full" } }),
        )
        .await
        .unwrap();
    {
        let db = mcp_studio_core::lock(&rt.db);
        let reads = mcp_studio_storage::capability::list_knowledge_read_paths(
            db.conn(),
            &ws_id,
            &worker2_sid,
        )
        .unwrap();
        assert!(reads.contains(".knowledges/plan.md"), "reads={reads:?}");
    }

    let before_xs = now_ms();
    let claim_xs = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_xs_id } }),
        )
        .await
        .unwrap();
    let xs_exp = claim_xs["claim_expires_at"].as_i64().unwrap();
    assert!(
        xs_exp >= before_xs + mcp_studio_core::capability::DEFAULT_XS_CLAIM_WINDOW_MS - 1_000
            && xs_exp
                <= before_xs + mcp_studio_core::capability::DEFAULT_XS_CLAIM_WINDOW_MS + 10_000,
        "expected ~3m lease for effort=xs, got delta {}",
        xs_exp - before_xs
    );

    // 7. effort=l rejects self-claim until planner steers priority_session_id with wave window.
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-1",
        Some(&worker_sid),
        &json!({
            "name": "session.set_env_report",
            "arguments": { "env_report": { "mlock": true }, "available_window": "wave" }
        }),
    )
    .await
    .unwrap();
    let l_rej = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_l_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(l_rej.code, "capability_rejected");
    assert!(
        l_rej.data.as_ref().unwrap()["rejections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "effort_planner_assigned_only")
    );

    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-1",
        Some(&planner_sid),
        &json!({
            "name": "ticket.set_priority",
            "arguments": { "ticket_id": t_l_id, "priority_session_id": worker_sid }
        }),
    )
    .await
    .unwrap();
    let l_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_l_id } }),
        )
        .await
        .unwrap();
    assert_eq!(l_ok["state"], "claimed");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn p1_catalog_normalization_and_effort_s_editor_auto_extend() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_p1_gate_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join(".knowledges/plan.md"),
        "# Plan
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/s_task.rs"),
        "pub fn s_task() -> bool { false }
",
    )
    .unwrap();
    seed_test_project_profile(&proj);

    let planner_sid = "sess-p1-planner";
    let worker_sid = "sess-p1-worker";
    let now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-p1-{}", std::process::id()),
                title: "P1 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-p1".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, now)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, now).unwrap();
        for (sid, agent, is_planner) in [
            (planner_sid, "planner-1", true),
            (worker_sid, "worker-1", false),
        ] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                &ws.id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(agent),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            if is_planner {
                mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                    db.conn(),
                    &ws.id,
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
        // Insert provider-specific override into model_effort_catalog (wildcard 'fast' is 'low').
        db.conn()
                .execute(
                    "INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort, budget_min, budget_max, notes, updated_at)
                     VALUES ('custom-prov', 'fast', 'xhigh', NULL, NULL, 'Custom override', ?1)",
                    params![now],
                )
                .unwrap();
        ws.id
    };

    // 1. session.set_manifest resolves raw_effort using SQLite model_effort_catalog override.
    let man = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(worker_sid),
            &json!({
                "name": "session.set_manifest",
                "arguments": {
                    "available_window": "30min",
                    "models": [{
                        "model_name": "custom-model",
                        "provider": "custom-prov",
                        "family": "cm",
                        "raw_effort": "fast",
                        "context_window": 128000,
                        "cost_class": "medium",
                        "privacy": "cloud"
                    }]
                }
            }),
        )
        .await
        .unwrap();
    let saved_model = &man["models"][0];
    assert_eq!(saved_model["effort"], "xhigh");
    assert_eq!(saved_model["model_entry_key"], "custom-prov/cm@xhigh");

    // 2. Expired effort=s claim auto-extends transparently during buffer.patch (no claim_on_hold).
    let t_s = rt
        .call_in_workspace_with_session(
            &ws_id,
            "planner-1",
            Some(planner_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Effort S virtual edit auto-extend",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/s_task.rs" }],
                    "effort_estimate": "s"
                }
            }),
        )
        .await
        .unwrap();
    let t_s_id = t_s["ticket_id"].as_str().unwrap().to_string();

    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-1",
        Some(worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker-1",
        Some(worker_sid),
        &json!({
            "name": "buffer.open",
            "arguments": {
                "ticket_id": t_s_id,
                "path": "src/s_task.rs",
                "expires_in_ms": 60000
            }
        }),
    )
    .await
    .unwrap();

    let past_exp = now_ms() - 1_000;
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute(
                "UPDATE tickets SET claim_expires_at = ?1 WHERE workspace_id = ?2 AND id = ?3",
                params![past_exp, ws_id, t_s_id],
            )
            .unwrap();
    }

    let patch_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(worker_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_s_id,
                    "path": "src/s_task.rs",
                    "mode": "replace",
                    "replacement": "pub fn s_task() -> bool { true }\n"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(patch_ok["path"], "src/s_task.rs");

    {
        let db = mcp_studio_core::lock(&rt.db);
        let t_after = repo::get_ticket(db.conn(), &ws_id, &t_s_id)
            .unwrap()
            .unwrap();
        assert_eq!(t_after.claim_hold_at, None);
        assert_eq!(t_after.claim_extended_count, 1);
        assert!(
            t_after.claim_expires_at.unwrap()
                >= now_ms() + mcp_studio_core::capability::DEFAULT_S_CLAIM_WINDOW_MS - 10_000
        );
        let auto_audit: i64 = db
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim_auto_extended'",
                    params![ws_id, t_s_id],
                    |r| r.get(0),
                )
                .unwrap();
        assert_eq!(auto_audit, 1);
    }

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn aud_a2_01_ensure_ticket_lock_propagates_db_error() {
    let rt = runtime();
    let db = mcp_studio_core::lock(&rt.db);
    db.conn().execute("DROP TABLE ticket_locks", []).unwrap();

    let err =
        ensure_ticket_lock(db.conn(), DEFAULT_WORKSPACE, "t_01", "src/lib.rs", "").unwrap_err();
    assert_eq!(err.code, "db_error");
}

#[tokio::test]
async fn t_debt_1_corrupt_ignored_paths_json_fails_closed_across_tools() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t-debt-1-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join("src/lib.rs"), "pub fn sample() -> i32 { 1 }\n").unwrap();

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "t-debt-1-ws".into(),
                title: "T-DEBT-1 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "t-debt-1".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        db.conn()
            .execute(
                "INSERT INTO workspace_http_policy (workspace_id, ignored_paths_json, updated_at)
                 VALUES (?1, '{not-valid-json', 101)
                 ON CONFLICT(workspace_id) DO UPDATE SET ignored_paths_json = excluded.ignored_paths_json",
                params![ws.id],
            )
            .unwrap();
        ws.id
    };

    let cases: Vec<(&str, Result<Value, ToolFailure>)> = vec![
        (
            "buffer.open",
            rt.handle_buffer_open(
                &ws_id,
                "agent-1",
                None,
                &json!({ "ticket_id": "t_01", "path": "src/lib.rs" }),
                102,
            ),
        ),
        (
            "symbol.rename.preview",
            rt.handle_symbol_op(
                &ws_id,
                "symbol.rename",
                "agent-1",
                None,
                &json!({ "preview": true, "old_name": "sample", "new_name": "renamed" }),
                103,
            ),
        ),
        (
            "symbol.transform.preview",
            rt.handle_symbol_transform(
                &ws_id,
                "agent-1",
                None,
                &json!({ "preview": true, "query": "(identifier) @id", "replacement": "x" }),
                104,
            ),
        ),
        (
            "workspace_project_dir_and_exclusions",
            rt.workspace_project_dir_and_exclusions(&ws_id, false)
                .map(|_| Value::Null),
        ),
        (
            "symbol.find",
            rt.handle_symbol_query(
                &ws_id,
                "symbol.find",
                None,
                &json!({ "name": "sample", "scope": "workspace" }),
            ),
        ),
        (
            "git.status",
            rt.handle_git_tool(&ws_id, "git.status", "agent-1", &json!({}), 105, false),
        ),
    ];

    let expected = cases.len() as u64;
    for (label, res) in cases {
        let err = res.expect_err(label);
        assert_eq!(err.code, "db_error", "{label}: {}", err.message);
        assert!(
            err.message.contains("ignored_paths_json"),
            "{label}: {}",
            err.message
        );
    }
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), expected);

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn t_debt_2_ticket_and_plan_tools_fail_closed_on_corrupt_ignored_paths() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t-debt-2-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join("src/lib.rs"), "pub fn sample() -> i32 { 1 }\n").unwrap();

    let (ws_id, req_id, plan_id) = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "t-debt-2-tools-ws".into(),
                title: "T-DEBT-2 Tools WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "t-debt-2-tools".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();

        let worker_sid = "cccc2222-1111-4111-8111-111111111111";
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws.id,
            worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-tdebt2"),
            "2025-06-18",
            3_600_000,
            101,
        )
        .unwrap();
        let req = repo::create_ticket_request(
            db.conn(),
            &ws.id,
            &repo::TicketRequestInput {
                title: "Existing bugfix request",
                description: "",
                ticket_type: domain::TicketCategory::Bugfix,
                reason: "edge case",
                evidence: "repro",
                urgency: domain::RequestUrgency::Normal,
                creator_session_id: worker_sid,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/lib.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
            },
            102,
        )
        .unwrap();
        let plan = mcp_studio_storage::plans::create_plan(
            db.conn(),
            &ws.id,
            &mcp_studio_storage::plans::NewPlan {
                title: "Sprint T-DEBT-2",
                goal: "Validate corrupt ignored_paths handling",
                kind: mcp_studio_core::plans::PlanKind::Sprint,
                knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
                milestones_json: r#"[{"id":"M1","title":"Gate","exit_criteria":["tests pass"]}]"#,
                draft_tickets_json: r#"[{"ref_key":"T1","milestone":"M1","title":"Check sample","ticket_type":"feature","files":[{"op":"update","path":"src/lib.rs"}]}]"#,
                created_by_agent: Some("lead"),
            },
            103,
        )
        .unwrap();
        db.conn()
            .execute(
                "UPDATE workspace_http_policy SET ignored_paths_json = '{not-valid-json' WHERE workspace_id = ?1",
                params![ws.id],
            )
            .unwrap();
        (ws.id, req.id, plan.id)
    };

    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = "cccc2222-1111-4111-8111-111111111111";

    let mut results = Vec::new();
    results.push((
        "ticket.create",
        rt.call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Blocked create",
                    "files": [{ "op": "update", "path": "src/lib.rs" }],
                    "knowledge_refs": [".knowledges/docs/plan.md"]
                }
            }),
        )
        .await,
    ));
    results.push((
        "ticket.request",
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Blocked request",
                    "reason": "sample returns wrong value",
                    "files": [{ "op": "update", "path": "src/lib.rs" }],
                    "knowledge_refs": [".knowledges/docs/plan.md"]
                }
            }),
        )
        .await,
    ));
    results.push((
        "ticket.approve_request",
        rt.call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.approve_request",
                "arguments": {
                    "ticket_id": req_id,
                    "open_to_others": true,
                    "files": [{ "op": "update", "path": "src/lib.rs" }]
                }
            }),
        )
        .await,
    ));
    results.push((
        "plan.validate",
        rt.call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "plan.validate",
                "arguments": { "plan_id": plan_id }
            }),
        )
        .await,
    ));

    let expected = results.len() as u64;
    for (label, res) in results {
        let err = res.expect_err(label);
        assert_eq!(err.code, "db_error", "{label}: {}", err.message);
        assert!(
            err.message.contains("ignored_paths_json"),
            "{label}: {}",
            err.message
        );
    }
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), expected);

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn t_debt_3_plan_read_and_workflow_status_propagate_db_errors() {
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE;
    let plan_id = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::plans::create_plan(
            db.conn(),
            ws_id,
            &mcp_studio_storage::plans::NewPlan {
                title: "Plan T-DEBT-3",
                goal: "Verify DB error propagation",
                kind: mcp_studio_core::plans::PlanKind::Sprint,
                knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
                milestones_json: "[]",
                draft_tickets_json: "[]",
                created_by_agent: Some("lead"),
            },
            100,
        )
        .unwrap()
        .id
    };

    // 1. Missing `ticket_dependencies` must fail workflow.status loudly.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE ticket_dependencies", [])
            .unwrap();
    }
    let dep_err = rt
        .call_in_workspace(
            ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(dep_err.code, "db_error");

    // 2. Missing `tickets` must fail both plan.read and workflow.status loudly.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn().execute("DROP TABLE tickets", []).unwrap();
    }
    let plan_err = rt
        .call_in_workspace(
            ws_id,
            "agent-1",
            &json!({ "name": "plan.read", "arguments": { "plan_id": plan_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(plan_err.code, "db_error");

    let tickets_err = rt
        .call_in_workspace(
            ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(tickets_err.code, "db_error");

    // 3. Missing `plans` must fail workflow.status loudly.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn().execute("DROP TABLE plans", []).unwrap();
    }
    let plans_err = rt
        .call_in_workspace(
            ws_id,
            "agent-1",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(plans_err.code, "db_error");
}

#[tokio::test]
async fn t_debt_4_record_tool_usage_analytics_counts_persist_error_on_quota_db_failure() {
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE;
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE workspace_quotas", [])
            .unwrap();
    }
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 0);
    rt.record_tool_usage_analytics(ws_id, "agent-1", "sess-1", 100, 200, 0, 50, 1_000);
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn d48_lsp_pressure_policy_preserves_delegated_lsp_mode_and_gates_auto() {
    use mcp_studio_ast_engine::SymbolSourceMode;
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel};

    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-d48-lsp-policy-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("scripts")).unwrap();
    std::fs::write(
        proj.join("scripts/player.gd"),
        "class_name Player
func move_unit(delta: float) -> void:
	pass
",
    )
    .unwrap();

    let delegated_sid = "11111111-2222-4333-8444-555555555555";
    let plain_sid = "22222222-2222-4333-8444-555555555555";
    let now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: "d48-lsp-policy".into(),
                title: "D48 LSP Policy".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                preferred_port: None,
                mcp_name: "d48-lsp-policy".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap();
        for sid in [delegated_sid, plain_sid] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                &ws.id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-d48"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
        }
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
            db.conn(),
            &ws.id,
            delegated_sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap();

        // Matrix check across all four PressureLevel tiers × Auto/Lsp × delegated/plain.
        for (level, auto_expected) in [
            (PressureLevel::Normal, true),
            (PressureLevel::Tight, true),
            (PressureLevel::Contention, false),
            (PressureLevel::Critical, false),
        ] {
            assert_eq!(
                effective_lsp_allowed_conn(
                    db.conn(),
                    &ws.id,
                    Some(delegated_sid),
                    SymbolSourceMode::Auto,
                    level,
                    now,
                )
                .unwrap(),
                auto_expected,
                "delegated Auto at {level:?}"
            );
            assert!(
                effective_lsp_allowed_conn(
                    db.conn(),
                    &ws.id,
                    Some(delegated_sid),
                    SymbolSourceMode::Lsp,
                    level,
                    now,
                )
                .unwrap(),
                "delegated explicit Lsp must stay allowed at {level:?}"
            );
            assert!(
                !effective_lsp_allowed_conn(
                    db.conn(),
                    &ws.id,
                    Some(plain_sid),
                    SymbolSourceMode::Auto,
                    level,
                    now,
                )
                .unwrap(),
                "non-delegated Auto must stay denied at {level:?}"
            );
            assert!(
                !effective_lsp_allowed_conn(
                    db.conn(),
                    &ws.id,
                    Some(plain_sid),
                    SymbolSourceMode::Lsp,
                    level,
                    now,
                )
                .unwrap(),
                "non-delegated Lsp must stay denied at {level:?}"
            );
        }
        ws.id
    };

    // Escalate governor to Critical.
    const MIB: u64 = 1024 * 1024;
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        now,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Critical);
    assert!(
        !rt.effective_lsp_allowed(&ws_id, Some(delegated_sid), SymbolSourceMode::Auto, now)
            .unwrap()
    );
    assert!(
        rt.effective_lsp_allowed(&ws_id, Some(delegated_sid), SymbolSourceMode::Lsp, now)
            .unwrap()
    );

    // Under Critical with mode = "auto", delegated session succeeds via fallback (never lsp+treesitter).
    let auto_res = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-d48",
            Some(delegated_sid),
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap();
    assert_ne!(auto_res["backend"], "lsp+treesitter");

    // Switch workspace to explicit mode = "lsp".
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("lsp".into()),
                ..Default::default()
            },
            now + 1,
        )
        .unwrap();
    }
    rt.invalidate_workspace_meta(&ws_id);

    // Delegated session remains allowed under Critical (reaches LSP adapter -> ast_error because no
    // GDScript LSP binary is installed, never lsp_not_delegated or memory_pressure).
    let del_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-d48",
            Some(delegated_sid),
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        del_err.code, "ast_error",
        "unexpected error: {}",
        del_err.message
    );

    // Non-delegated session is still rejected with lsp_not_delegated.
    let denied_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-d48",
            Some(plain_sid),
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_err.code, "lsp_not_delegated");

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn d48_reclaim_for_pressure_and_janitor_reap_warm_lsp_sessions() {
    use mcp_studio_ast_engine::{
        LspSidecarSource, SymbolSource, lsp_session_count, reap_lsp_sessions,
    };
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel};

    const MIB: u64 = 1024 * 1024;
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-d48-reap-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_a = dir.join("a");
    let proj_b = dir.join("b");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();
    let mock_script = dir.join("mock_lsp.py");
    let log_path = dir.join("events.log");
    let log_literal = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    std::fs::write(
        &mock_script,
        format!(
            r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_literal}

def log_event(name):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(name + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    return json.loads(sys.stdin.read(length))

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.write(f"Content-Length: {{len(raw)}}\r\n\r\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": {{"capabilities": {{"documentSymbolProvider": True}}}}}})
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "shutdown":
        log_event("shutdown")
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        log_event("exit")
        break
"#
        ),
    )
    .unwrap();

    reap_lsp_sessions(std::time::Duration::ZERO, 0);
    let script_arg = mock_script.to_string_lossy().into_owned();
    let warm = |proj: &std::path::Path| {
        let lsp = LspSidecarSource::new(proj)
            .with_file_path("src/lib.rs")
            .with_binary("python3")
            .with_args([script_arg.clone()]);
        assert!(lsp.list_symbols("fn x() {}").unwrap().is_empty());
    };

    // 1. reclaim_for_pressure at Critical reaps all warm LSP sessions and reports freed bytes.
    let rt = runtime();
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        1_000,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Critical);

    warm(&proj_a);
    warm(&proj_b);
    assert_eq!(lsp_session_count(), 2);

    let freed = rt.reclaim_for_pressure(0, 2_000);
    assert!(
        freed >= 32 * MIB,
        "expected >= 32 MiB reclaimed, got {freed}"
    );
    assert_eq!(lsp_session_count(), 0);

    // 2. run_janitor_tick_full at Critical also reaps warm sessions and records a reclaim event.
    warm(&proj_a);
    assert_eq!(lsp_session_count(), 1);
    let events_before = rt.governor.snapshot().reclaim_events_total;
    rt.run_janitor_tick_full(20_000).unwrap();
    assert_eq!(lsp_session_count(), 0);
    assert!(rt.governor.snapshot().reclaim_events_total > events_before);

    let log_events = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(log_events.lines().filter(|l| *l == "shutdown").count(), 3);
    assert_eq!(log_events.lines().filter(|l| *l == "exit").count(), 3);

    reap_lsp_sessions(std::time::Duration::ZERO, 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn c1_lsp_delegation_helpers_and_dispatch_fail_closed_on_db_errors() {
    use mcp_studio_ast_engine::SymbolSourceMode;
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel};

    // Case A: missing `mcp_session_delegations` fails closed across helper chain and dispatch_args.
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let sid = "c1c1c1c1-2222-4333-8444-555555555555";
    let now = now_ms();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("lsp".into()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-c1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        db.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();

        assert_eq!(
            can_exec_lsp_conn(db.conn(), &ws_id, Some(sid), now)
                .unwrap_err()
                .code,
            "db_error"
        );
        assert_eq!(
            effective_lsp_allowed_conn(
                db.conn(),
                &ws_id,
                Some(sid),
                SymbolSourceMode::Auto,
                PressureLevel::Normal,
                now,
            )
            .unwrap_err()
            .code,
            "db_error"
        );
        assert_eq!(
            effective_lsp_allowed_conn(
                db.conn(),
                &ws_id,
                Some(sid),
                SymbolSourceMode::Lsp,
                PressureLevel::Critical,
                now,
            )
            .unwrap_err()
            .code,
            "db_error"
        );
        assert!(
            !effective_lsp_allowed_conn(
                db.conn(),
                &ws_id,
                Some(sid),
                SymbolSourceMode::Auto,
                PressureLevel::Critical,
                now,
            )
            .unwrap()
        );
    }

    assert_eq!(
        rt.can_exec_lsp(&ws_id, Some(sid), now).unwrap_err().code,
        "db_error"
    );
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 1);

    assert_eq!(
        rt.effective_lsp_allowed(&ws_id, Some(sid), SymbolSourceMode::Lsp, now)
            .unwrap_err()
            .code,
        "db_error"
    );
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 2);

    assert_eq!(
        rt.require_lsp_exec_delegation(&ws_id, Some(sid), now)
            .unwrap_err()
            .code,
        "db_error"
    );
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);

    const MIB: u64 = 1024 * 1024;
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        now,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Critical);
    assert!(
        !rt.effective_lsp_allowed(&ws_id, Some(sid), SymbolSourceMode::Auto, now)
            .unwrap()
    );
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);

    let dispatch_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-c1",
            Some(sid),
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(dispatch_err.code, "db_error");
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 4);

    // Case B: missing `workspace_http_policy` breaks `workspaces::get` in dispatch_args gate.
    let rt2 = runtime();
    {
        let db = mcp_studio_core::lock(&rt2.db);
        db.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
    }
    let ws_err = rt2
        .call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "agent-c1",
            None,
            &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(ws_err.code, "db_error");
    assert_eq!(rt2.metrics.persist_errors.load(Ordering::Relaxed), 1);

    // Case C: Ok(None) (workspace row absent) flows to `not_found` inside `dispatch_args`,
    // never `db_error` (call directly because `insert_tool_call` rejects missing workspace FK with `DbError::Constraint`).
    let rt3 = runtime();
    let missing_err = rt3
        .dispatch_args(
            "ws-does-not-exist",
            "symbol.list",
            "agent-c1",
            None,
            &json!({ "path": "scripts/player.gd" }),
            "call-c1-missing",
        )
        .unwrap_err();
    assert_eq!(missing_err.code, "not_found");
    assert_eq!(rt3.metrics.persist_errors.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn t_sh_1_plan_approval_and_job_cwd_fail_closed_on_db_errors() {
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let now = now_ms();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-1-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
    std::fs::write(
        proj.join(".knowledges/docs/plan.md"),
        "# Plan
",
    )
    .unwrap();

    let (draft_plan, ready_plan) = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                require_plan_approval: Some(true),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        let make_plan = |title: &str| {
            mcp_studio_storage::plans::create_plan(
                db.conn(),
                &ws_id,
                &mcp_studio_storage::plans::NewPlan {
                    title,
                    goal: "Verify fail-closed workspace loading",
                    kind: mcp_studio_core::plans::PlanKind::Sprint,
                    knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#,
                    milestones_json: "[]",
                    draft_tickets_json: r#"[{"ref_key":"T1","title":"Create file","files":[{"op":"create","path":"src/new_sh1.rs"}]}]"#,
                    created_by_agent: Some("lead"),
                },
                now,
            )
            .unwrap()
        };
        let draft_plan = make_plan("SH1 Draft");
        let ready_plan = make_plan("SH1 Ready");
        let ready_plan =
            mcp_studio_storage::plans::mark_plan_ready(db.conn(), &ws_id, &ready_plan.id, now)
                .unwrap();

        // Missing workspace row (`Ok(None)`) yields `not_found` without bumping `persist_errors`.
        assert_eq!(
            rt.load_workspace_required(db.conn(), "ws-does-not-exist", "for test")
                .unwrap_err()
                .code,
            "not_found"
        );
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 0);
        (draft_plan, ready_plan)
    };

    // Sanity check: while DB is healthy, `plan.promote` enforces `require_plan_approval`.
    let unapproved_err = rt
        .handle_plan_tool(
            &ws_id,
            "plan.promote",
            "lead",
            None,
            &json!({ "plan_id": ready_plan.id }),
            now,
        )
        .unwrap_err();
    assert_eq!(unapproved_err.code, "plan_approval_required");

    // Break `workspaces::get` by dropping `workspace_http_policy`.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
        assert_eq!(
            rt.load_workspace_required(db.conn(), &ws_id, "for test")
                .unwrap_err()
                .code,
            "db_error"
        );
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 1);

        assert_eq!(
            rt.validate_plan_readiness(db.conn(), &ws_id, None, &draft_plan, now)
                .unwrap_err()
                .code,
            "db_error"
        );
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 2);
    }

    // `plan.validate` fails closed and leaves the draft plan unmutated.
    let val_err = rt
        .handle_plan_tool(
            &ws_id,
            "plan.validate",
            "lead",
            None,
            &json!({ "plan_id": draft_plan.id }),
            now,
        )
        .unwrap_err();
    assert_eq!(val_err.code, "db_error");
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);

    // `plan.promote` fails closed and never creates tickets or bypasses approval.
    let prom_err = rt
        .handle_plan_tool(
            &ws_id,
            "plan.promote",
            "lead",
            None,
            &json!({ "plan_id": ready_plan.id }),
            now,
        )
        .unwrap_err();
    assert_eq!(prom_err.code, "db_error");
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 4);
    {
        let db = mcp_studio_core::lock(&rt.db);
        let d_after = mcp_studio_storage::plans::get_plan(db.conn(), &ws_id, &draft_plan.id)
            .unwrap()
            .unwrap();
        let r_after = mcp_studio_storage::plans::get_plan(db.conn(), &ws_id, &ready_plan.id)
            .unwrap()
            .unwrap();
        assert_eq!(d_after.status, "draft");
        assert_eq!(r_after.status, "ready");
        assert!(
            repo::list_tickets(db.conn(), &ws_id, None)
                .unwrap()
                .is_empty()
        );
    }

    // `job.start` distinguishes absent workspace (`not_found`) from DB error (`db_error`).
    let rt_job = runtime();
    for ws in ["ws-does-not-exist", DEFAULT_WORKSPACE] {
        rt_job.set_job_command_policy(
            ws,
            mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo"]),
        );
    }
    let job_missing_err = rt_job
        .dispatch_args(
            "ws-does-not-exist",
            "job.start",
            "agent-sh1",
            None,
            &json!({ "program": "echo", "args": ["blocked"] }),
            "call-sh1-job-missing",
        )
        .unwrap_err();
    assert_eq!(job_missing_err.code, "not_found");
    assert_eq!(rt_job.metrics.persist_errors.load(Ordering::Relaxed), 0);

    {
        let db = mcp_studio_core::lock(&rt_job.db);
        db.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
    }
    let job_db_err = rt_job
        .dispatch_args(
            DEFAULT_WORKSPACE,
            "job.start",
            "agent-sh1",
            None,
            &json!({ "program": "echo", "args": ["blocked"] }),
            "call-sh1-job-db",
        )
        .unwrap_err();
    assert_eq!(job_db_err.code, "db_error");
    assert_eq!(rt_job.metrics.persist_errors.load(Ordering::Relaxed), 1);

    let _ = std::fs::remove_dir_all(&proj);
}

#[tokio::test]
async fn t_sh_4_policy_quota_and_delegations_fail_closed_on_db_errors() {
    let now = 1_796_342_400_000i64;
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-4-proj-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&proj).unwrap();
    let sid = "tsh4-session-1";
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::workspaces::set_quotas(
            db.conn(),
            &ws_id,
            &mcp_studio_core::policy::WorkspaceQuotaConfig {
                max_daily_tokens: 1000,
                max_index_symbols: 1000,
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-sh4"),
            "2025-06-18",
            3_600_000,
            now,
        )
        .unwrap();
    }

    let pctx = mcp_studio_core::policy::PolicyContext {
        agent_id: Some("agent-sh4"),
        session_source: Some(mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID),
        tool: "ticket.list",
        path: None,
        branch: None,
        now_ms: now,
    };

    // Healthy baselines.
    assert!(rt.evaluate_policy_dsl(&ws_id, &pctx).unwrap().allowed);
    assert!(rt.check_workspace_quota(&ws_id, now).is_ok());

    // 1. Policy DSL DB error fails closed (`db_error` + `persist_errors++`).
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE workspace_http_policy", [])
            .unwrap();
    }
    let pol_err = rt.evaluate_policy_dsl(&ws_id, &pctx).unwrap_err();
    assert_eq!(pol_err.code, "db_error");
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 1);

    // 2. Quota DB errors fail closed across `daily_tokens_used`, `workspace_symbol_count`, and `get_quotas`.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE agent_token_usage", [])
            .unwrap();
    }
    rt.invalidate_daily_tokens(&ws_id);
    assert!(matches!(
        rt.check_workspace_quota(&ws_id, now).unwrap_err(),
        QuotaCheckError::Db(ref tf)
            if tf.code == "db_error" && tf.message.contains("daily token usage")
    ));
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 2);
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE workspace_symbols", [])
            .unwrap();
        db.conn()
            .execute("UPDATE workspace_quotas SET max_daily_tokens = 0", [])
            .unwrap();
    }
    rt.invalidate_workspace_meta(&ws_id);
    rt.invalidate_symbol_count(&ws_id);
    assert!(matches!(
        rt.check_workspace_quota(&ws_id, now).unwrap_err(),
        QuotaCheckError::Db(ref tf)
            if tf.code == "db_error" && tf.message.contains("symbol count")
    ));
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE workspace_quotas", [])
            .unwrap();
    }
    rt.invalidate_workspace_meta(&ws_id);
    assert!(matches!(
        rt.check_workspace_quota(&ws_id, now).unwrap_err(),
        QuotaCheckError::Db(ref tf)
            if tf.code == "db_error" && tf.message.contains("workspace quotas")
    ));
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 4);

    // 3. `knowledge.write` and `ticket.create` delegation gates fail closed on DB error.
    let rt_del = runtime();
    let ws2 = DEFAULT_WORKSPACE.to_string();
    {
        let db = mcp_studio_core::lock(&rt_del.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws2,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws2,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-sh4"),
            "2025-06-18",
            3_600_000,
            now,
        )
        .unwrap();
        db.conn()
            .execute("DROP TABLE mcp_session_delegations", [])
            .unwrap();
    }
    let kw_err = rt_del
        .require_knowledge_write_delegation(&ws2, Some(sid), now)
        .unwrap_err();
    assert_eq!(kw_err.code, "db_error");
    let tc_err = rt_del
        .require_ticket_create_delegation(&ws2, Some(sid), now)
        .unwrap_err();
    assert_eq!(tc_err.code, "db_error");
    let mem_err = rt_del
        .handle_memory_tool(
            &ws2,
            "memory.write",
            Some(sid),
            &json!({ "name": "x", "content": "y" }),
            now,
        )
        .unwrap_err();
    assert_eq!(mem_err.code, "db_error");
    let prof_err = rt_del
        .handle_profile_tool(
            &ws2,
            "profile.set_project",
            Some(sid),
            &json!({ "user_confirmed": true }),
            now,
        )
        .unwrap_err();
    assert_eq!(prof_err.code, "db_error");
    let upd_err = rt_del
        .handle_ticket_update(
            &ws2,
            "agent-sh4",
            Some(sid),
            &json!({ "ticket_id": "t-1", "state": "open" }),
            now,
        )
        .unwrap_err();
    assert_eq!(upd_err.code, "db_error");
    let ext_err = rt_del
        .dispatch_args(
            &ws2,
            "ticket.extend_claim",
            "agent-sh4",
            Some(sid),
            &json!({ "ticket_id": "t-1" }),
            "call-sh4-ext",
        )
        .unwrap_err();
    assert_eq!(ext_err.code, "db_error");
    let _ = pending_notices_for_workspace_with_session(&rt_del, &ws2, "agent-sh4", Some(sid));
    assert_eq!(rt_del.metrics.persist_errors.load(Ordering::Relaxed), 7);

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn t_sh_9_manifest_validation_skips_cold_lsp_in_auto_mode_and_preserves_lsp_mode() {
    use mcp_studio_ast_engine::{SymbolSourceMode, lsp_session_count, reap_lsp_sessions};
    use std::time::Duration;

    reap_lsp_sessions(Duration::ZERO, 0);
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-9-manifest-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let rs_file = dir.join("src/lib.rs");
    std::fs::write(
        &rs_file,
        "pub fn demo() {}
",
    )
    .unwrap();

    // Cold pool + Auto mode: manifest validation disables LSP to avoid unnecessary cold-start.
    let auto_res = manifest_symbol_resolver(SymbolSourceMode::Auto, &dir, "src/lib.rs", true);
    assert!(!auto_res.is_lsp_allowed());
    assert!(!auto_res.is_lsp_active());
    assert_eq!(lsp_session_count(), 0);
    assert!(
        auto_res
            .find_definition_with_backend(
                "pub fn demo() {}
",
                "demo"
            )
            .unwrap()
            .1
            .is_some()
    );
    assert_eq!(lsp_session_count(), 0);

    // Explicit Lsp mode keeps LSP enabled for delegated sessions (`D44`, `K-LSP-01`).
    let lsp_res = manifest_symbol_resolver(SymbolSourceMode::Lsp, &dir, "src/lib.rs", true);
    assert!(lsp_res.is_lsp_allowed());

    // Undelegated sessions remain blocked in Lsp mode.
    let denied_res = manifest_symbol_resolver(SymbolSourceMode::Lsp, &dir, "src/lib.rs", false);
    assert!(!denied_res.is_lsp_allowed());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_sh_11_tools_profile_workflow_git_and_helpers_fail_closed() {
    let now = 1_796_342_500_000i64;
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-11-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sid = "tsh11-session-1";
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-sh11"),
            "2025-06-18",
            3_600_000,
            now,
        )
        .unwrap();
        db.conn().execute("DROP TABLE user_profile", []).unwrap();
    }

    assert_eq!(
        rt.require_profiling_gate(&ws_id).unwrap_err().code,
        "db_error"
    );
    assert_eq!(
        rt.handle_profile_tool(&ws_id, "profile.set_user", Some(sid), &json!({}), now)
            .unwrap_err()
            .code,
        "db_error"
    );
    assert_eq!(
        rt.handle_workflow_status(&ws_id, Some(sid))
            .unwrap_err()
            .code,
        "db_error"
    );
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);

    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn().execute("DROP TABLE workspaces", []).unwrap();
        assert_eq!(
            workspace_project_dir(db.conn(), &ws_id).unwrap_err().code,
            "db_error"
        );
        assert_eq!(
            workspace_knowledge_dir(db.conn(), &ws_id).unwrap_err().code,
            "db_error"
        );
    }
    assert_eq!(
        rt.workspace_git_branch(&ws_id).unwrap_err().code,
        "db_error"
    );
    assert_eq!(
        rt.handle_git_tool(&ws_id, "git.status", "agent-sh11", &json!({}), now, false)
            .unwrap_err()
            .code,
        "db_error"
    );
    let _ = rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "src/lib.rs" }));
    assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 6);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_sh_15_hover_and_workspace_symbols_require_lsp_exec_delegation() {
    let now = 1_796_342_600_000i64;
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-15-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn greet() -> i32 { 42 }\n").unwrap();

    let sid = "tsh15-session-no-lsp";
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::touch_session(db.conn(), &ws_id, sid, now).unwrap();
    }

    // Unconditional D44 gating check regardless of workspace symbol_source mode.
    assert!(requires_lsp_exec_delegation("symbol.hover", None));
    assert!(requires_lsp_exec_delegation("symbol.hover", Some("auto")));
    assert!(requires_lsp_exec_delegation("symbol.hover", Some("lsp")));
    assert!(requires_lsp_exec_delegation(
        "symbol.workspace_symbols",
        None
    ));
    assert!(requires_lsp_exec_delegation(
        "symbol.workspace_symbols",
        Some("auto")
    ));
    assert!(requires_lsp_exec_delegation(
        "symbol.workspace_symbols",
        Some("lsp")
    ));

    let hover_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(sid),
            &json!({
                "name": "symbol.hover",
                "arguments": { "path": "src/lib.rs", "name": "greet" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(hover_err.code, "lsp_not_delegated");

    let ws_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(sid),
            &json!({
                "name": "symbol.workspace_symbols",
                "arguments": { "query": "greet" }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(ws_err.code, "lsp_not_delegated");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_sh_15_rename_refs_and_format_lsp_gate_and_fallback() {
    let now = now_ms();
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-sh-15-wire-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    seed_test_project_profile(&dir);
    std::fs::write(dir.join(".knowledges/docs/spec.md"), "# Spec\n").unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn greet() -> i32 { 42 }\npub fn caller() -> i32 { greet() }\n",
    )
    .unwrap();

    let sid = delegate_test_ticket_session(&rt, &ws_id);
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                symbol_source: Some("auto".to_string()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    }

    // In `auto` mode without a warm/delegated LSP session, cross-file find, references,
    // and rename preview fall back cleanly to `symbol_index`.
    let find_ws = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "symbol.find",
                "arguments": { "name": "greet", "scope": "workspace" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(find_ws["backend"], "symbol_index");
    assert_eq!(find_ws["found"], true);

    let refs_ws = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "symbol.references",
                "arguments": { "name": "greet", "scope": "workspace" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(refs_ws["backend"], "symbol_index");

    let rename_prev = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "symbol.rename",
                "arguments": { "old_name": "greet", "new_name": "hello", "preview": true }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rename_prev["backend"], "symbol_index");
    assert_eq!(rename_prev["preview"], true);

    // Single-file rename and formatted commit in `auto` (cold/undelegated) use tree_sitter/cli.
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Rename greet",
                    "knowledge_refs": [".knowledges/docs/spec.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-sh15",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "agent-sh15",
        Some(&sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": tid, "path": "src/lib.rs" }
        }),
    )
    .await
    .unwrap();
    let renamed = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "symbol.rename",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/lib.rs",
                    "old_name": "greet",
                    "new_name": "hello"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(renamed["backend"], "tree_sitter");
    let committed = rt
        .call_in_workspace_with_session(
            &ws_id,
            "agent-sh15",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Rename greet function to hello in src/lib.rs with CLI formatter fallback",
                    "format": true,
                    "split_mappings": [{
                        "from_path": "src/lib.rs",
                        "from_symbol": "greet",
                        "to_path": "src/lib.rs",
                        "to_symbol": "hello"
                    }]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);
    assert_eq!(committed["format_backend"], "cli");

    // Strict `symbol_source = "lsp"` rejects undelegated rename preview, cross-file find, and refs.
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                symbol_source: Some("lsp".to_string()),
                ..Default::default()
            },
            now + 1,
        )
        .unwrap();
    }
    for (name, args) in [
        (
            "symbol.find",
            json!({ "name": "hello", "scope": "workspace" }),
        ),
        (
            "symbol.references",
            json!({ "name": "hello", "scope": "workspace" }),
        ),
        (
            "symbol.rename",
            json!({ "old_name": "hello", "new_name": "hi", "preview": true }),
        ),
    ] {
        let err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-sh15",
                Some(&sid),
                &json!({ "name": name, "arguments": args }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "lsp_not_delegated", "tool={name}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_symbol_snippet_distinguishes_missing_and_stale_ranges() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-load-snippet-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let src = "pub fn greet() -> &'static str { \"halo — dunia\" }\n";
    std::fs::write(dir.join("src/lib.rs"), src).unwrap();

    // Valid byte range returns the exact source slice.
    let ok = super::readonly::load_symbol_snippet(&dir, "src/lib.rs", 0, src.len()).unwrap();
    assert_eq!(ok, src);

    // Missing file reports explicit read failure instead of empty string.
    let missing_err =
        super::readonly::load_symbol_snippet(&dir, "src/missing.rs", 0, 10).unwrap_err();
    assert!(
        missing_err.contains("failed to read 'src/missing.rs'"),
        "unexpected error: {missing_err}"
    );

    // Out-of-bounds range reports stale/invalid range.
    let oob_err = super::readonly::load_symbol_snippet(&dir, "src/lib.rs", 0, 9_999).unwrap_err();
    assert!(
        oob_err.contains("stale or invalid byte range"),
        "unexpected error: {oob_err}"
    );

    // Mid-UTF-8 byte offset inside the 3-byte em dash ('—') fails explicitly.
    let em_dash_pos = src.find('—').unwrap();
    let utf8_err =
        super::readonly::load_symbol_snippet(&dir, "src/lib.rs", em_dash_pos, em_dash_pos + 1)
            .unwrap_err();
    assert!(
        utf8_err.contains("stale or invalid byte range"),
        "unexpected error: {utf8_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn symbol_find_surfaces_source_error_and_warnings_when_indexed_file_missing() {
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel};

    const MIB: u64 = 1024 * 1024;
    let now = 1_796_342_700_000i64;
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-sym-stale-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let alpha_src = "pub fn alpha() -> i32 { 42 }\n";
    let beta_src = "pub fn beta() -> i32 { 7 }\n";
    std::fs::write(dir.join("src/stale.rs"), alpha_src).unwrap();
    std::fs::write(dir.join("src/ok.rs"), beta_src).unwrap();

    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                symbol_source: Some("treesitter".to_string()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::symbol_index::reindex_file(
            db.conn(),
            &ws_id,
            "src/stale.rs",
            alpha_src,
            1_000,
            now,
        )
        .unwrap();
        mcp_studio_storage::symbol_index::reindex_file(
            db.conn(),
            &ws_id,
            "src/ok.rs",
            beta_src,
            1_000,
            now,
        )
        .unwrap();
    }

    // Remove the indexed file and freeze background index sync at L3 Critical so
    // `symbol.find` reads the stale SQLite row directly.
    std::fs::remove_file(dir.join("src/stale.rs")).unwrap();
    rt.governor.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        now + 100,
    );
    assert_eq!(rt.governor.level(), PressureLevel::Critical);

    let stale_res = rt
        .call_in_workspace(
            &ws_id,
            "agent-sym-stale",
            &json!({ "name": "symbol.find", "arguments": { "name": "alpha" } }),
        )
        .await
        .unwrap();
    assert_eq!(stale_res["found"], true);
    assert_eq!(stale_res["backend"], "symbol_index");
    let def = &stale_res["definitions"][0];
    assert!(def["source"].is_null(), "expected null source: {stale_res}");
    assert!(
        def["source_error"]
            .as_str()
            .unwrap_or("")
            .contains("failed to read 'src/stale.rs'"),
        "expected source_error: {stale_res}"
    );
    let warnings = stale_res["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0]
            .as_str()
            .unwrap_or("")
            .contains("alpha: failed to read 'src/stale.rs'"),
        "unexpected warnings: {stale_res}"
    );

    // Existing file stays clean without `source_error` or `warnings`.
    let ok_res = rt
        .call_in_workspace(
            &ws_id,
            "agent-sym-stale",
            &json!({ "name": "symbol.find", "arguments": { "name": "beta" } }),
        )
        .await
        .unwrap();
    assert_eq!(ok_res["found"], true);
    let ok_def = &ok_res["definitions"][0];
    assert_eq!(ok_def["source"], "pub fn beta() -> i32 { 7 }");
    assert!(ok_def.get("source_error").is_none());
    assert!(ok_res.get("warnings").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn estimate_workspace_file_bytes_handles_sizes_missing_and_non_file() {
    const MIN_CLAIM: u64 = 4_096;
    let now = 1_796_342_800_000i64;
    let rt = runtime();
    let ws_id = DEFAULT_WORKSPACE.to_string();
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-est-bytes-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/small.rs"), b"fn a() {}").unwrap();
    std::fs::write(dir.join("src/large.rs"), vec![b'x'; 10_000]).unwrap();
    std::fs::write(dir.join("blocker"), b"not a directory").unwrap();

    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    }

    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({})),
        MIN_CLAIM
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "   " })),
        MIN_CLAIM
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "../escape.rs" })),
        MIN_CLAIM
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "src/small.rs" })),
        MIN_CLAIM
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "src/large.rs" })),
        10_000
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "src/missing.rs" })),
        MIN_CLAIM
    );
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "src" })),
        MIN_CLAIM
    );
    // Triggers non-NotFound metadata error (`ENOTDIR` on Unix) without panicking.
    assert_eq!(
        rt.estimate_workspace_file_bytes(&ws_id, &json!({ "path": "blocker/child.rs" })),
        MIN_CLAIM
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t_d40_2_ticket_claim_rejects_dirty_blocked_buffer_and_allows_disjoint_or_discarded() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-d40-2-claim-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join(".knowledges/plan.md"),
        "# Plan
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/shared.rs"),
        "pub fn shared() -> i32 { 1 }
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/other.rs"),
        "pub fn other() -> i32 { 2 }
",
    )
    .unwrap();
    seed_test_project_profile(&proj);

    let ts_now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-d40-2-{}", std::process::id()),
                title: "D40-2 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-d40-2".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            db.conn(),
            &ws.id,
            true,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        ws.id
    };

    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = "sess-d40-2-worker".to_string();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-d40-2"),
            "2025-06-18",
            3_600_000,
            ts_now,
        )
        .unwrap();
    }

    // Lead creates a feature ticket on src/shared.rs; worker claims and opens/patches a buffer.
    let feat = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Feature on shared",
                    "ticket_type": "feature",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/shared.rs", "symbol": "shared" }]
                }
            }),
        )
        .await
        .unwrap();
    let feat_id = feat["ticket_id"].as_str().unwrap().to_string();

    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": feat_id } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({
            "name": "buffer.open",
            "arguments": { "ticket_id": feat_id, "path": "src/shared.rs", "expires_in_ms": 180_000 }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": feat_id,
                "path": "src/shared.rs",
                "symbol": "shared",
                "target": "pub fn shared() -> i32 { 1 }",
                "replacement": "pub fn shared() -> i32 { 10 }"
            }
        }),
    )
    .await
    .unwrap();

    // 1. Disjoint target (`src/other.rs`) is allowed even while `src/shared.rs` buffer is open.
    let disjoint_req = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Bug on disjoint file",
                    "reason": "other returns wrong value",
                    "urgency": "normal",
                    "blocked_ticket_id": feat_id,
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/other.rs", "symbol": "other" }]
                }
            }),
        )
        .await
        .unwrap();
    let disjoint_id = disjoint_req["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "lead",
        Some(&lead_sid),
        &json!({
            "name": "ticket.approve_request",
            "arguments": { "ticket_id": disjoint_id }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": disjoint_id } }),
    )
    .await
    .unwrap();

    // Completing the disjoint bugfix restores the feature ticket back to claimed.
    for next_state in ["in_progress", "review", "done"] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.update",
                "arguments": { "ticket_id": disjoint_id, "state": next_state, "reason": "resolved" }
            }),
        )
        .await
        .unwrap();
    }
    let feat_restored = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::tickets::get_ticket(db.conn(), &ws_id, &feat_id)
            .unwrap()
            .unwrap()
    };
    assert_eq!(feat_restored.state, "claimed");

    // 2. Overlapping target (`src/shared.rs`) MUST fail closed with `dirty_blocked_ticket_buffer`.
    let overlap_req = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Bug on shared file",
                    "reason": "shared returns wrong value",
                    "urgency": "normal",
                    "blocked_ticket_id": feat_id,
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/shared.rs", "symbol": "shared" }]
                }
            }),
        )
        .await
        .unwrap();
    let overlap_id = overlap_req["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "lead",
        Some(&lead_sid),
        &json!({
            "name": "ticket.approve_request",
            "arguments": { "ticket_id": overlap_id }
        }),
    )
    .await
    .unwrap();

    let claim_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": overlap_id } }),
        )
        .await
        .unwrap_err();
    assert_eq!(claim_err.code, "dirty_blocked_ticket_buffer");
    let err_data = claim_err.data.expect("error must include dirty_paths data");
    assert_eq!(err_data["blocked_ticket_id"], feat_id);
    assert_eq!(err_data["ticket_id"], overlap_id);
    assert_eq!(err_data["dirty_paths"], json!(["src/shared.rs"]));

    // State remains unmutated after fail-closed rejection.
    {
        let db = mcp_studio_core::lock(&rt.db);
        assert_eq!(
            mcp_studio_storage::tickets::get_ticket(db.conn(), &ws_id, &feat_id)
                .unwrap()
                .unwrap()
                .state,
            "claimed"
        );
        assert_eq!(
            mcp_studio_storage::tickets::get_ticket(db.conn(), &ws_id, &overlap_id)
                .unwrap()
                .unwrap()
                .state,
            "open"
        );
    }

    // 3. Discarding the dirty buffer allows claiming the overlapping bugfix and pausing feature.
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({
            "name": "buffer.discard",
            "arguments": { "ticket_id": feat_id, "path": "src/shared.rs" }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": overlap_id } }),
    )
    .await
    .unwrap();
    let feat_paused = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::tickets::get_ticket(db.conn(), &ws_id, &feat_id)
            .unwrap()
            .unwrap()
    };
    assert_eq!(feat_paused.state, "blocked");
    assert_eq!(
        feat_paused.pending_reason,
        format!("paused for bugfix {overlap_id}")
    );

    let _ = std::fs::remove_dir_all(&proj);
}

#[tokio::test]
async fn t_d40_4_and_t_d40_5_refactor_request_auto_escalation_and_trojan_scope_guards() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-d40-4-5-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join(".knowledges/plan.md"),
        "# Plan
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/foo.rs"),
        "pub fn api(x: i32) -> i32 { helper(x) }
fn helper(x: i32) -> i32 { x + 1 }
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/lead_src.rs"),
        "pub fn lead_api() -> i32 { 1 }\n",
    )
    .unwrap();
    seed_test_project_profile(&proj);

    let ts_now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-d40-4-5-{}", std::process::id()),
                title: "D40-4-5 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-d40-4-5".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            db.conn(),
            &ws.id,
            true,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        ws.id
    };

    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = "sess-d40-4-5-worker".to_string();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-d40-4-5"),
            "2025-06-18",
            3_600_000,
            ts_now,
        )
        .unwrap();
    }

    // Create & claim ticket A on src/foo.rs (no open buffer so B can pause A cleanly).
    let ticket_a = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Feature A",
                    "ticket_type": "feature",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/foo.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let a_id = ticket_a["ticket_id"].as_str().unwrap().to_string();
    let a_orig_files = {
        let db = mcp_studio_core::lock(&rt.db);
        repo::get_ticket(db.conn(), &ws_id, &a_id)
            .unwrap()
            .unwrap()
            .files_json
    };
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": a_id } }),
    )
    .await
    .unwrap();

    // 1. Disallowed ticket_type and free-form blocked-scope expansion args are rejected.
    let err_tt = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Feature bypass",
                    "ticket_type": "feature",
                    "reason": "bypass",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/new.rs" }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_tt.code, "invalid_params");

    for bad_key in [
        "blocked_files",
        "parent_files",
        "expand_files",
        "expand_blocked_files",
        "blocked_ticket_files",
    ] {
        let mut args = json!({
            "title": "Trojan expand",
            "ticket_type": "refactor",
            "reason": "split",
            "blocked_ticket_id": a_id,
            "knowledge_refs": [".knowledges/plan.md"],
            "files": [
                { "op": "update", "path": "src/foo.rs" },
                { "op": "create", "path": "src/foo_helpers.rs" }
            ]
        });
        args.as_object_mut().unwrap().insert(
            bad_key.to_string(),
            json!([{ "op": "update", "path": "src/secret.rs" }]),
        );
        // Isolate each rejected key on its own agent/session so consecutive
        // invalid_params errors do not trip SessionGuardTracker (`agent_loop_detected`).
        let bad_agent = format!("worker-bad-{bad_key}");
        let bad_sid = format!("sess-d40-4-5-bad-{bad_key}");
        let err = rt
            .call_in_workspace_with_session(
                &ws_id,
                &bad_agent,
                Some(&bad_sid),
                &json!({ "name": "ticket.request", "arguments": args }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "invalid_params", "key={bad_key}");
    }

    // 2. Emergency refactor with cross-dir create or delete is rejected.
    let err_topo = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Bad topology",
                    "ticket_type": "refactor",
                    "urgency": "emergency",
                    "reason": "split",
                    "blocked_ticket_id": a_id,
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/foo.rs" },
                        { "op": "create", "path": "other/escape.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_topo.code, "invalid_params");

    // 3. Valid emergency refactor request previews deterministic additions without mutating A.
    let req_b = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Split foo.rs",
                    "ticket_type": "refactor",
                    "urgency": "emergency",
                    "reason": "srp split",
                    "blocked_ticket_id": a_id,
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/foo.rs" },
                        { "op": "create", "path": "src/foo_helpers.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    let b_id = req_b["ticket_id"].as_str().unwrap().to_string();
    assert_eq!(req_b["ticket_type"], "refactor");
    assert_eq!(
        req_b["planned_blocked_scope_additions"],
        json!([{ "op": "update", "path": "src/foo_helpers.rs" }])
    );
    {
        let db = mcp_studio_core::lock(&rt.db);
        assert_eq!(
            repo::get_ticket(db.conn(), &ws_id, &a_id)
                .unwrap()
                .unwrap()
                .files_json,
            a_orig_files
        );
    }

    // 4. Auto-escalate B after 3 minutes (no Lead approval) -> strict commit gate enforced.
    {
        let db = mcp_studio_core::lock(&rt.db);
        let esc = repo::escalate_due_emergency_requests(
            db.conn(),
            ts_now + domain::EMERGENCY_REVIEW_WINDOW_MS + 1_000,
        )
        .unwrap();
        assert_eq!(esc.len(), 1);
        assert_eq!(esc[0].1, b_id);
    }
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": b_id } }),
    )
    .await
    .unwrap();
    for (p, create) in [("src/foo.rs", false), ("src/foo_helpers.rs", true)] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": b_id, "path": p, "create": create }
            }),
        )
        .await
        .unwrap();
    }

    // Violating Option A (`pub(crate) fn helper`) is rejected with refactor_not_behavior_preserving.
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": b_id,
                "path": "src/foo.rs",
                "mode": "replace",
                "replacement": "mod foo_helpers;
pub fn api(x: i32) -> i32 { foo_helpers::helper(x) }
"
            }
        }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": b_id,
                "path": "src/foo_helpers.rs",
                "mode": "replace",
                "replacement": "pub(crate) fn helper(x: i32) -> i32 { x + 1 }
        "
            }
        }),
    )
    .await
    .unwrap();
    let commit_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": b_id,
                    "comment": "Verify strict behavior-preserving refactor rejects visibility change"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(commit_err.code, "refactor_not_behavior_preserving");

    // Reopen and commit a clean behavior-preserving split (`pub use foo_helpers::api;`).
    for (p, create, body) in [
        (
            "src/foo.rs",
            false,
            "mod foo_helpers;
pub use foo_helpers::api;
fn helper(x: i32) -> i32 { x + 1 }
",
        ),
        (
            "src/foo_helpers.rs",
            true,
            "pub fn api(x: i32) -> i32 { x + 1 }
",
        ),
    ] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": b_id, "path": p, "create": create }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": b_id,
                    "path": p,
                    "mode": "replace",
                    "replacement": body
                }
            }),
        )
        .await
        .unwrap();
    }
    let ok_commit = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": b_id,
                    "comment": "Extract api symbol into src/foo_helpers.rs and re-export from src/foo.rs"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok_commit["committed"], true);
    for st in ["review", "done"] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.update",
                "arguments": { "ticket_id": b_id, "state": st, "reason": "split done" }
            }),
        )
        .await
        .unwrap();
    }

    // AUD-D40-06 / AUD-D40.07: the verified split widens ticket A's manifest atomically on
    // `B -> Done`, and the lock handoff restores A's claim over the widened scope.
    let a_expanded_files = {
        let db = mcp_studio_core::lock(&rt.db);
        let a = repo::get_ticket(db.conn(), &ws_id, &a_id).unwrap().unwrap();
        assert_eq!(a.state, "claimed");
        assert_eq!(a.mcp_session_id.as_deref(), Some(worker_sid.as_str()));
        let mut paths: Vec<String> = repo::parse_ticket_files_strict(&a.files_json)
            .unwrap()
            .into_iter()
            .map(|t| t.path)
            .collect();
        paths.sort();
        assert_eq!(paths, vec!["src/foo.rs", "src/foo_helpers.rs"]);
        let mut locked: Vec<String> = db
            .conn()
            .prepare("SELECT path FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY path")
            .unwrap()
            .query_map(rusqlite::params![ws_id, a_id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        locked.sort();
        assert_eq!(locked, vec!["src/foo.rs", "src/foo_helpers.rs"]);
        let expanded: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.blocked_scope_expanded'",
                rusqlite::params![ws_id, a_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(expanded, 1);
        a.files_json
    };

    // 5. Lead-approved refactor request allows revising `files` (no longer hardcoded bugfix),
    // rejects free-form blocked-scope expansion args, and skips the strict auto-escalation gate.
    // (It targets a disjoint source file so it does not collide with A's widened locks.)
    let norm_ref = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Lead-approved refactor",
                    "ticket_type": "refactor",
                    "urgency": "normal",
                    "reason": "reorganize",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/lead_src.rs" },
                        { "op": "create", "path": "src/extra_mod.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    let norm_id = norm_ref["ticket_id"].as_str().unwrap().to_string();
    let err_app_trojan = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.approve_request",
                "arguments": {
                    "ticket_id": norm_id,
                    "blocked_files": [{ "op": "update", "path": "src/evil.rs" }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_app_trojan.code, "invalid_params");

    let app_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.approve_request",
                "arguments": {
                    "ticket_id": norm_id,
                    "files": [
                        { "op": "update", "path": "src/lead_src.rs" },
                        { "op": "create", "path": "src/approved_mod.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(app_ok["state"], "open");

    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": norm_id } }),
    )
    .await
    .unwrap();
    for (p, create, body) in [
        (
            "src/lead_src.rs",
            false,
            "pub fn lead_api() -> i32 { 1 }
pub(crate) fn extra() -> i32 { 2 }
",
        ),
        (
            "src/approved_mod.rs",
            true,
            "pub fn approved_api() -> i32 { 42 }
",
        ),
    ] {
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": norm_id, "path": p, "create": create }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": norm_id,
                    "path": p,
                    "mode": "replace",
                    "replacement": body
                }
            }),
        )
        .await
        .unwrap();
    }
    let lead_commit = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": norm_id,
                    "comment": "Split lead-approved module targets while preserving existing ticket scopes"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(lead_commit["committed"], true);

    // Ticket A's manifest was widened exactly once by the verified `B -> Done`; the later
    // request and approval of the unrelated lead-approved split leave it untouched.
    {
        let db = mcp_studio_core::lock(&rt.db);
        assert_ne!(a_expanded_files, a_orig_files);
        assert_eq!(
            repo::get_ticket(db.conn(), &ws_id, &a_id)
                .unwrap()
                .unwrap()
                .files_json,
            a_expanded_files
        );
    }

    let _ = std::fs::remove_dir_all(&proj);
}

#[tokio::test]
async fn t_d40_9_buffer_commit_enforces_active_parallel_contracts_and_refs() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-d40-9-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    let orig = concat!(
        "pub fn api(x: i32) -> i32 { helper(x) }\n",
        "pub fn api2(x: i32) -> i32 { x + 2 }\n",
        "fn helper(x: i32) -> i32 { x + 1 }\n",
    );
    std::fs::write(proj.join("src/foo.rs"), orig).unwrap();
    seed_test_project_profile(&proj);

    let ts_now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-d40-9-{}", std::process::id()),
                title: "D40-9 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-d40-9".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            db.conn(),
            &ws.id,
            true,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        ws.id
    };

    let worker_sid = "sess-d40-9-worker".to_string();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-d40-9"),
            "2025-06-18",
            3_600_000,
            ts_now,
        )
        .unwrap();
    }

    let (a_id, b_id) = {
        let db = mcp_studio_core::lock(&rt.db);
        let conn = db.conn();
        let refs = r#"[".knowledges/plan.md"]"#;
        // Active parallel ticket A owns a public contract on `api`.
        let a = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn,
            &ws_id,
            "Feature A",
            "",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/foo.rs"}]"#,
            refs,
            None,
            ts_now,
        )
        .unwrap();
        let api_hash = mcp_studio_ast_engine::public_contract_hash_in(
            orig,
            "api",
            mcp_studio_ast_engine::AstLanguage::Rust,
        )
        .unwrap()
        .unwrap();
        mcp_studio_storage::tickets::upsert_contract_hashed(
            conn,
            &ws_id,
            &a.id,
            &mcp_studio_storage::tickets::ContractWrite {
                symbol: "api",
                kind: "function",
                signature_json: "{}",
                public_hash: &api_hash,
            },
            ts_now,
        )
        .unwrap();

        // Active parallel ticket C references A's public `api2` via `ticket_refs`.
        let c = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn,
            &ws_id,
            "Consumer C",
            "",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/consumer.rs"}]"#,
            refs,
            None,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::tickets::add_ref(conn, &ws_id, &c.id, &a.id, "api2", "", ts_now)
            .unwrap();

        // Cancelled ticket D must be ignored by the active-parallel contract check.
        let d = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn,
            &ws_id,
            "Cancelled D",
            "",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/foo.rs"}]"#,
            refs,
            None,
            ts_now,
        )
        .unwrap();
        conn.execute(
            "UPDATE tickets SET state = 'cancelled' WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![ws_id, d.id],
        )
        .unwrap();
        mcp_studio_storage::tickets::upsert_contract_hashed(
            conn,
            &ws_id,
            &d.id,
            &mcp_studio_storage::tickets::ContractWrite {
                symbol: "removed_api",
                kind: "function",
                signature_json: "{}",
                public_hash: "stale-hash",
            },
            ts_now,
        )
        .unwrap();

        // Ticket B is the refactor split commit under test.
        let b = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn,
            &ws_id,
            "Refactor B",
            "",
            Some(mcp_studio_core::tickets::TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/foo.rs"},{"op":"create","path":"src/foo_helpers.rs"}]"#,
            refs,
            None,
            ts_now + 1,
        )
        .unwrap();
        mcp_studio_storage::tickets::try_claim_with_session(
            conn,
            &ws_id,
            &b.id,
            "worker",
            Some(&worker_sid),
            ts_now + 2,
            3_600_000,
        )
        .unwrap()
        .unwrap();
        (a.id, b.id)
    };

    let reopen_buffers = |rt: &Arc<ToolRuntime>, foo_src: &str, helper_src: &str| {
        let rt = rt.clone();
        let ws_id = ws_id.clone();
        let b_id = b_id.clone();
        let worker_sid = worker_sid.clone();
        let foo_src = foo_src.to_string();
        let helper_src = helper_src.to_string();
        async move {
            for (p, create) in [("src/foo.rs", false), ("src/foo_helpers.rs", true)] {
                rt.call_in_workspace_with_session(
                    &ws_id,
                    "worker",
                    Some(&worker_sid),
                    &json!({
                        "name": "buffer.open",
                        "arguments": { "ticket_id": b_id, "path": p, "create": create }
                    }),
                )
                .await
                .unwrap();
            }
            for (p, body) in [("src/foo.rs", foo_src), ("src/foo_helpers.rs", helper_src)] {
                rt.call_in_workspace_with_session(
                    &ws_id,
                    "worker",
                    Some(&worker_sid),
                    &json!({
                        "name": "buffer.patch",
                        "arguments": {
                            "ticket_id": b_id,
                            "path": p,
                            "mode": "replace",
                            "replacement": body
                        }
                    }),
                )
                .await
                .unwrap();
            }
        }
    };

    // 1. Moving `api2` (referenced only via ticket_refs) without a re-export fails closed.
    reopen_buffers(
        &rt,
        "mod foo_helpers;\npub use foo_helpers::api;\nfn helper(x: i32) -> i32 { x + 1 }\n",
        "pub fn api(x: i32) -> i32 { x + 1 }\npub fn api2(x: i32) -> i32 { x + 2 }\n",
    )
    .await;
    let err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": b_id,
                    "comment": "Verify active parallel contract guard rejects missing api2 re-export"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "public_contract_violation");
    assert!(err.message.contains("api2"), "{}", err.message);
    assert!(err.message.contains(&a_id), "{}", err.message);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        orig
    );

    // 2. Valid re-exports plus a dangling `mod ghost_module;` fails closed.
    reopen_buffers(
        &rt,
        "mod ghost_module;\nmod foo_helpers;\npub use foo_helpers::{api, api2};\nfn helper(x: i32) -> i32 { x + 1 }\n",
        "pub fn api(x: i32) -> i32 { x + 1 }\npub fn api2(x: i32) -> i32 { x + 2 }\n",
    )
    .await;
    let err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": b_id,
                    "comment": "Verify dangling module declaration ghost_module fails closed on commit"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "dangling_module_reference");
    assert!(err.message.contains("ghost_module"), "{}", err.message);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        orig
    );

    // 3. Preserving both public symbols via `pub use` (and ignoring cancelled ticket D) succeeds.
    let clean_foo =
        "mod foo_helpers;\npub use foo_helpers::{api, api2};\nfn helper(x: i32) -> i32 { x + 1 }\n";
    let clean_helpers =
        "pub fn api(x: i32) -> i32 { x + 1 }\npub fn api2(x: i32) -> i32 { x + 2 }\n";
    reopen_buffers(&rt, clean_foo, clean_helpers).await;
    let ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": b_id,
                    "comment": "Preserve api and api2 via pub use re-export from src/foo_helpers.rs"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok["committed"], true);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        clean_foo
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo_helpers.rs")).unwrap(),
        clean_helpers
    );

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn t_d40_8_mcp_ticket_request_downgrades_emergency_on_foreign_lock() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-d40-8-downgrade-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(proj.join("src/target.rs"), "pub fn run() {}\n").unwrap();
    seed_test_project_profile(&proj);

    let ts_now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-d40-8-dg-{}", std::process::id()),
                title: "D40-8 Downgrade WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-d40-8".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            db.conn(),
            &ws.id,
            true,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        ws.id
    };

    let holder_sid = "sess-d40-8-holder";
    let requester_sid = "sess-d40-8-requester";
    let holder_ticket_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let conn = db.conn();
        for (sid, name) in [(holder_sid, "holder"), (requester_sid, "requester")] {
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn,
                &ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some(name),
                "2025-06-18",
                3_600_000,
                ts_now,
            )
            .unwrap();
        }
        let holder = mcp_studio_storage::tickets::create_ticket_with_manifest(
            conn,
            &ws_id,
            "Holder task",
            "",
            Some(mcp_studio_core::tickets::TicketCategory::Feature),
            r#"[{"op":"update","path":"src/target.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::tickets::try_claim_with_session(
            conn,
            &ws_id,
            &holder.id,
            "holder",
            Some(holder_sid),
            ts_now + 1,
            3_600_000,
        )
        .unwrap()
        .unwrap();
        holder.id
    };

    let resp = rt
        .call_in_workspace_with_session(
            &ws_id,
            "requester",
            Some(requester_sid),
            &json!({
                "name": "ticket.request",
                "arguments": {
                    "title": "Split target",
                    "ticket_type": "refactor",
                    "urgency": "emergency",
                    "reason": "extract helper module",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/target.rs" },
                        { "op": "create", "path": "src/target_helpers.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(resp["urgency"], "normal");
    assert_eq!(resp["requested_urgency"], "emergency");
    assert_eq!(resp["downgraded_from_urgency"], "emergency");
    assert!(resp["emergency_at"].is_null());
    assert!(resp["review_window_ms"].is_null());
    assert!(
        resp["downgrade_reason"]
            .as_str()
            .unwrap()
            .contains(&holder_ticket_id),
        "{resp}"
    );

    std::fs::remove_dir_all(&proj).ok();
}

#[tokio::test]
async fn t_43_4_ticket_create_srp_grab_bag_scope_reuse_and_fail_closed_profile() {
    use mcp_studio_core::profile::ProjectProfile;
    use mcp_studio_core::srp::SrpGateMode;

    let rt = runtime();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let proj = std::env::temp_dir().join(format!("mcp-t43-4-{}-{suffix}", std::process::id()));
    let proj_other =
        std::env::temp_dir().join(format!("mcp-t43-4-other-{}-{suffix}", std::process::id()));
    mcp_studio_core::remove_temp_dir(&proj);
    mcp_studio_core::remove_temp_dir(&proj_other);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(proj_other.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj_other.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        proj.join("src/a.rs"),
        "pub fn alpha() {}\npub fn alpha_two() {}\npub fn alpha_three() {}\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/b.rs"), "pub fn beta() {}\n").unwrap();
    std::fs::write(proj.join("src/c.rs"), "pub fn gamma() {}\n").unwrap();
    std::fs::write(
        proj.join("src/token_parser.rs"),
        "pub fn parse_token(raw: &str) -> &str { raw }\n",
    )
    .unwrap();
    std::fs::write(
        proj_other.join("src/foreign_token.rs"),
        "pub fn parse_token_foreign(raw: &str) -> &str { raw }\n",
    )
    .unwrap();
    seed_test_project_profile(&proj);
    seed_test_project_profile(&proj_other);

    let ts_now = now_ms();
    let (ws_id, ws_other_id) = {
        let db = mcp_studio_core::lock(&rt.db);
        let mk_ws = |slug: String, dir: &std::path::Path| {
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug,
                    title: "T-43.4 WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-t43-4".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                ts_now,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                ts_now,
            )
            .unwrap();
            ws.id
        };
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        let a = mk_ws(format!("ws-t43-4-a-{suffix}"), &proj);
        let b = mk_ws(format!("ws-t43-4-b-{suffix}"), &proj_other);
        mcp_studio_storage::symbol_index::reindex_file(
            db.conn(),
            &a,
            "src/token_parser.rs",
            "pub fn parse_token(raw: &str) -> &str { raw }\n",
            ts_now,
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::symbol_index::reindex_file(
            db.conn(),
            &b,
            "src/foreign_token.rs",
            "pub fn parse_token_foreign(raw: &str) -> &str { raw }\n",
            ts_now,
            ts_now,
        )
        .unwrap();
        (a, b)
    };
    assert_ne!(ws_id, ws_other_id);
    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);

    let set_mode = |mode: SrpGateMode| {
        let profile = ProjectProfile {
            srp_gate_mode: mode,
            ..ProjectProfile::default()
        };
        let md = mcp_studio_core::profile::render_project_profile_markdown(&profile);
        std::fs::write(proj.join(".knowledges/project-profile.md"), md).unwrap();
    };

    // 1. Balanced mode: grab-bag create rejected; op: create returns scoped reuse_candidates;
    //    blast radius & multi-verb surface as non-blocking srp_warnings.
    let grab_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add helper file",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/helpers.rs" }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(grab_err.code, "srp_grab_bag_file");

    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add token decoder and refactor logger",
                    "effort_estimate": "xs",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "create", "path": "src/token_decoder.rs" },
                        { "op": "update", "path": "src/a.rs" },
                        { "op": "update", "path": "src/b.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    let cands = created["reuse_candidates"].as_array().unwrap();
    assert!(
        cands.iter().any(|c| c["path"] == "src/token_parser.rs"
            && c["name"] == "parse_token"
            && c["kind"] == "function"
            && c["line"] == 1),
        "expected parse_token reuse candidate: {created}"
    );
    assert!(
        !cands.iter().any(|c| c["path"] == "src/foreign_token.rs"),
        "foreign workspace symbol must not leak: {cands:?}"
    );
    let warn_rules: Vec<&str> = created["srp_warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["rule"].as_str())
        .collect();
    assert!(warn_rules.contains(&"srp_ticket_blast_radius"), "{created}");
    assert!(warn_rules.contains(&"srp_multi_verb_scope"), "{created}");

    // Update-only ticket skips reuse_candidates lookup.
    let upd_only = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Tune token parser",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/token_parser.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(upd_only["reuse_candidates"], json!([]));

    // 2. Warn mode: grab-bag create succeeds with warning.
    set_mode(SrpGateMode::Warn);
    let warned = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Temporary utility file",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/utils.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    assert!(
        warned["srp_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["rule"] == "srp_grab_bag_file" && w["severity"] == "warn"),
        "{warned}"
    );

    // 3. Off mode: grab-bag allowed silently and reuse_candidates empty.
    set_mode(SrpGateMode::Off);
    let off_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add token helper and refactor cache",
                    "effort_estimate": "xs",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "create", "path": "src/util.rs" },
                        { "op": "update", "path": "src/a.rs" },
                        { "op": "update", "path": "src/b.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(off_ok["srp_warnings"], json!([]));
    assert_eq!(off_ok["reuse_candidates"], json!([]));

    // 4. Strict mode: XS blast radius with 3 distinct files is blocked, while 3 symbols in
    //    the same file count as 1 file and pass.
    set_mode(SrpGateMode::Strict);
    let strict_same_file_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Touch three symbols in one file",
                    "effort_estimate": "xs",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/a.rs", "symbol": "alpha" },
                        { "op": "update", "path": "src/a.rs", "symbol": "alpha_two" },
                        { "op": "update", "path": "src/a.rs", "symbol": "alpha_three" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(strict_same_file_ok["srp_warnings"], json!([]));

    let strict_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Touch three files",
                    "effort_estimate": "xs",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/a.rs" },
                        { "op": "update", "path": "src/b.rs" },
                        { "op": "update", "path": "src/c.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(strict_err.code, "srp_ticket_blast_radius");

    // 5. Corrupt project-profile.md fails closed with profile_error.
    std::fs::write(
        proj.join(".knowledges/project-profile.md"),
        "---\nsrp_gate_mode: \"invalid_mode\"\n---\n",
    )
    .unwrap();
    let prof_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Should fail closed",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/a.rs" }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(prof_err.code, "profile_error");

    mcp_studio_core::remove_temp_dir(&proj);
    mcp_studio_core::remove_temp_dir(&proj_other);
}

#[tokio::test]
async fn t_43_5_srp_hints_commit_gate_waivers_audit_and_anti_livelock() {
    use mcp_studio_core::profile::ProjectProfile;
    use mcp_studio_core::srp::SrpGateMode;

    let rt = runtime();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let proj = std::env::temp_dir().join(format!("mcp-t43-5-{}-{suffix}", std::process::id()));
    mcp_studio_core::remove_temp_dir(&proj);
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();

    // Non-trivial function (>= 25 AST tokens & >= 5 statements) that will be fingerprinted.
    let orig_fn_src = r#"pub fn compute_invoice_total(items: &[i64], tax_bps: i64, discount: i64) -> i64 {
    let mut subtotal: i64 = 0;
    for price in items {
        if *price > 0 {
            subtotal += *price;
        }
    }
    let after_discount = (subtotal - discount).max(0);
    let tax = (after_discount * tax_bps) / 10_000;
    let total = after_discount + tax;
    total
}
"#;
    let dup_fn_renamed = r#"pub fn calculate_order_sum(prices: &[i64], rate_bps: i64, rebate: i64) -> i64 {
    let mut sum: i64 = 0;
    for amount in prices {
        if *amount > 0 {
            sum += *amount;
        }
    }
    let discounted = (sum - rebate).max(0);
    let levy = (discounted * rate_bps) / 10_000;
    let grand = discounted + levy;
    grand
}
"#;
    let target_orig = "pub fn toggle_mode(flag_a: bool) -> bool {\n    flag_a\n}\n";
    let caller_src = "fn call_one_off() { let _ = one_off_helper(1); }\n";

    std::fs::write(proj.join("src/billing.rs"), orig_fn_src).unwrap();
    std::fs::write(proj.join("src/target.rs"), target_orig).unwrap();
    std::fs::write(proj.join("src/caller.rs"), caller_src).unwrap();
    seed_test_project_profile(&proj);

    let ts_now = now_ms();
    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t43-5-{suffix}"),
                title: "T-43.5 WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t43-5".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            ts_now,
        )
        .unwrap();
        mcp_studio_storage::profile::set_workspace_profiling_skipped(
            db.conn(),
            &ws.id,
            true,
            ts_now,
        )
        .unwrap();
        for (rel, body) in [
            ("src/billing.rs", orig_fn_src),
            ("src/target.rs", target_orig),
            ("src/caller.rs", caller_src),
        ] {
            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&proj.join(rel));
            mcp_studio_storage::symbol_index::reindex_file(
                db.conn(),
                &ws.id,
                rel,
                body,
                mtime,
                ts_now,
            )
            .unwrap();
        }
        ws.id
    };

    let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
    let worker_sid = mcp_studio_storage::mcp_sessions::new_uuid();
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::upsert_session(
            db.conn(),
            &ws_id,
            &worker_sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker-t43-5"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            ts_now,
        )
        .unwrap();
    }

    // Create ticket covering src/target.rs (update) and src/one_off.rs (create).
    let created = rt
        .call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add order total helper",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/target.rs" },
                        { "op": "create", "path": "src/one_off.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    let tid = created["ticket_id"].as_str().unwrap().to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/target.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&worker_sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/one_off.rs" } }),
    )
    .await
    .unwrap();

    // 1. symbol.replace adding a second bool flag emits non-blocking `srp_hints` (`srp_flag_param_growth`).
    let sym_rep = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "symbol.replace",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/target.rs",
                    "symbol": "toggle_mode",
                    "content": "pub fn toggle_mode(flag_a: bool, flag_b: bool) -> bool {\n    flag_a && flag_b\n}"
                }
            }),
        )
        .await
        .unwrap();
    let rep_hints = sym_rep["srp_hints"].as_array().unwrap();
    assert!(
        rep_hints
            .iter()
            .any(|h| h["rule"] == "srp_flag_param_growth" && h["will_block_commit"] == false),
        "expected srp_flag_param_growth hint: {sym_rep}"
    );

    // 2. buffer.patch with exact duplicate emits non-blocking `srp_hints` (`will_block_commit: true`).
    let patched = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/one_off.rs",
                    "mode": "replace",
                    "replacement": format!("fn one_off_helper(v: i64) -> i64 {{ v + 1 }}\n{dup_fn_renamed}")
                }
            }),
        )
        .await
        .unwrap();
    let patch_hints = patched["srp_hints"].as_array().unwrap();
    assert!(
        patch_hints.iter().any(|h| {
            h["rule"] == "srp_exact_duplicate"
                && h["will_block_commit"] == true
                && h["reuse_candidates"][0]["path"] == "src/billing.rs"
                && h["reuse_candidates"][0]["name"] == "compute_invoice_total"
        }),
        "expected exact duplicate hint with reuse peer: {patched}"
    );

    // 3. buffer.commit blocks `srp_exact_duplicate`, leaves disk untouched, tracks srp_reject_count,
    //    emits escalation_hint on retry 2, and does NOT trip SessionGuardTracker on rejections 1..=3.
    for attempt in 1..=3u64 {
        let rej = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker",
                Some(&worker_sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": {
                        "ticket_id": tid,
                        "comment": "Attempt committing duplicate calculate_order_sum helper to verify SRP gate",
                        "format": false
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(rej.code, "srp_gate_rejected", "attempt {attempt}: {rej:?}");
        let data = rej.data.as_ref().unwrap();
        assert_eq!(data["srp_reject_count"], attempt);
        assert_eq!(data["findings"][0]["rule"], "srp_exact_duplicate");
        assert_eq!(
            data["findings"][0]["reuse_candidates"][0]["path"],
            "src/billing.rs"
        );
        if attempt >= 2 {
            assert!(
                data["escalation_hint"]
                    .as_str()
                    .unwrap_or("")
                    .contains("ticket.request"),
                "expected escalation hint on attempt {attempt}: {data}"
            );
        }
    }
    assert!(
        !proj.join("src/one_off.rs").exists(),
        "rejected commit must not write disk"
    );
    let breaker = rt.inspect_session_breaker(&ws_id, &worker_sid, now_ms());
    assert!(
        !breaker.tripped && breaker.consecutive_errors == 0,
        "guided SRP rejections 1..=3 must not trip SessionGuardTracker: {breaker:?}"
    );

    // 4. Vague & global waivers are rejected fail-closed.
    let vague_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Submit SRP waiver for calculate_order_sum in one_off module",
                    "srp_waivers": [{
                        "rule": "srp_exact_duplicate",
                        "target_symbol": "calculate_order_sum",
                        "reason": "refactor saja biar rapi"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(vague_err.code, "srp_waiver_invalid");

    let bypass_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Attempt global skip_srp_gate flag on one_off billing helper",
                    "skip_srp_gate": true
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(bypass_err.code, "srp_waiver_invalid");

    // 5. Strict mode requires lead approval for waivers.
    let strict_md = mcp_studio_core::profile::render_project_profile_markdown(&ProjectProfile {
        srp_gate_mode: SrpGateMode::Strict,
        ..ProjectProfile::default()
    });
    std::fs::write(proj.join(".knowledges/project-profile.md"), strict_md).unwrap();
    let need_lead = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Request strict-mode SRP waiver for calculate_order_sum currency pipeline",
                    "srp_waivers": [{
                        "rule": "srp_exact_duplicate",
                        "target_symbol": "calculate_order_sum",
                        "reason": "billing ledger and order preview diverge in upcoming currency rounding pipeline"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(need_lead.code, "srp_waiver_requires_lead");

    // 6. Back to Balanced mode: valid technical waiver passes commit, writes `srp.waiver_applied`
    //    audit record, and post-publish check surfaces `srp_single_use_helper` for `one_off_helper`.
    let balanced_md = mcp_studio_core::profile::render_project_profile_markdown(&ProjectProfile {
        srp_gate_mode: SrpGateMode::Balanced,
        ..ProjectProfile::default()
    });
    std::fs::write(proj.join(".knowledges/project-profile.md"), balanced_md).unwrap();

    rt.bypass_commit_parity_for_test
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let committed = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&worker_sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Commit one_off billing helper with scoped audited SRP waiver",
                    "srp_waivers": [{
                        "rule": "srp_exact_duplicate",
                        "target_symbol": "calculate_order_sum",
                        "reason": "billing ledger and order preview diverge in upcoming currency rounding pipeline"
                    }]
                }
            }),
        )
        .await
        .unwrap();
    rt.bypass_commit_parity_for_test
        .store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(committed["committed"], true);
    assert_eq!(
        committed["srp_waivers_applied"].as_array().unwrap().len(),
        1
    );
    let warnings = committed["srp_warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["rule"] == "srp_single_use_helper" && w["target"] == "one_off_helper"),
        "expected srp_single_use_helper warning: {committed}"
    );

    {
        let db = mcp_studio_core::lock(&rt.db);
        let waiver_count =
            mcp_studio_storage::tickets::count_ticket_srp_waivers(db.conn(), &ws_id, &tid).unwrap();
        assert_eq!(waiver_count, 1);
        let viol_count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'srp.violation' AND target_id = ?2",
                params![&ws_id, &tid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(viol_count, 3, "expected 3 audited srp.violation entries");
    }

    mcp_studio_core::remove_temp_dir(&proj);
}

#[tokio::test]
async fn t_43_5_srp_cache_workspace_isolation_and_governor_reclaim() {
    let rt = runtime();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let proj_a = std::env::temp_dir().join(format!("mcp-t43-5-a-{}-{suffix}", std::process::id()));
    let proj_b = std::env::temp_dir().join(format!("mcp-t43-5-b-{}-{suffix}", std::process::id()));
    mcp_studio_core::remove_temp_dir(&proj_a);
    mcp_studio_core::remove_temp_dir(&proj_b);
    for p in [&proj_a, &proj_b] {
        std::fs::create_dir_all(p.join(".knowledges")).unwrap();
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::write(p.join(".knowledges/plan.md"), "# Plan\n").unwrap();
        seed_test_project_profile(p);
    }

    let body = r#"pub fn shared_tax_calc(items: &[i64], bps: i64, cut: i64) -> i64 {
    let mut acc: i64 = 0;
    for x in items {
        if *x > 0 {
            acc += *x;
        }
    }
    let net = (acc - cut).max(0);
    let fee = (net * bps) / 10_000;
    let out = net + fee;
    out
}
"#;
    std::fs::write(proj_b.join("src/tax.rs"), body).unwrap();

    let ts_now = now_ms();
    let (ws_a, ws_b) = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, ts_now).unwrap();
        let mk = |slug: String, dir: &std::path::Path| {
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug,
                    title: "ISO WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "iso".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                ts_now,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                ts_now,
            )
            .unwrap();
            ws.id
        };
        let a = mk(format!("ws-iso-a-{suffix}"), &proj_a);
        let b = mk(format!("ws-iso-b-{suffix}"), &proj_b);
        let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&proj_b.join("src/tax.rs"));
        mcp_studio_storage::symbol_index::reindex_file(
            db.conn(),
            &b,
            "src/tax.rs",
            body,
            mtime,
            ts_now,
        )
        .unwrap();
        (a, b)
    };

    // Warm cache for workspace B.
    let indexed_b = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::symbol_index::list_indexed_mtimes(db.conn(), &ws_b)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>()
    };
    let loaded_b = crate::virtual_editor::load_peer_fingerprints(
        &rt.srp_cache,
        &ws_b,
        &proj_b,
        &indexed_b,
        &std::collections::HashSet::new(),
    );
    assert_eq!(loaded_b.len(), 1);
    assert_eq!(mcp_studio_core::lock(&rt.srp_cache).len(), 1);

    // Committing the exact same body in workspace A must succeed (zero cross-workspace leak, D21).
    let lead_a = delegate_test_ticket_session(&rt, &ws_a);
    let created = rt
        .call_in_workspace_with_session(
            &ws_a,
            "lead",
            Some(&lead_a),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add workspace A tax calc",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/tax_a.rs" }]
                }
            }),
        )
        .await
        .unwrap();
    let tid_a = created["ticket_id"].as_str().unwrap();
    rt.call_in_workspace_with_session(
        &ws_a,
        "lead",
        Some(&lead_a),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_a } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a,
        "lead",
        Some(&lead_a),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_a, "path": "src/tax_a.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a,
        "lead",
        Some(&lead_a),
        &json!({ "name": "buffer.patch", "arguments": { "ticket_id": tid_a, "path": "src/tax_a.rs", "mode": "replace", "replacement": body } }),
    )
    .await
    .unwrap();
    let committed = rt
        .call_in_workspace_with_session(
            &ws_a,
            "lead",
            Some(&lead_a),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_a,
                    "comment": "Update tax_a calculation logic to verify SRP cache workspace isolation"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);

    // ResourceGovernor reclaim frees cached fingerprints under pressure (D48).
    let freed = rt.reclaim_for_pressure(1_024, now_ms());
    assert!(
        freed > 0,
        "reclaim_for_pressure must free srp_cache entries"
    );
    assert_eq!(mcp_studio_core::lock(&rt.srp_cache).len(), 0);

    mcp_studio_core::remove_temp_dir(&proj_a);
    mcp_studio_core::remove_temp_dir(&proj_b);
}

#[tokio::test]
async fn t_44_3_commit_parity_gate_comments_splits_explanations_and_session_guard() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_t44_3_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# Commit Parity Gate\n").unwrap();
    let orig_editor = concat!(
        "pub fn alpha(x: i32) -> i32 { helper(x) }\n",
        "pub fn beta(y: i32) -> i32 { y * 2 }\n",
        "fn helper(x: i32) -> i32 { x + 1 }\n",
    );
    std::fs::write(proj.join("src/editor.rs"), orig_editor).unwrap();
    seed_test_project_profile(&proj);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t44-3-{}", std::process::id()),
                title: "T44.3 Parity WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t44-3".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };
    let sid = delegate_test_ticket_session(&rt, &ws_id);

    // Configure a tight session guard so we can verify 3 exempt parity retries vs 4th+ tripping.
    {
        let mut guard = mcp_studio_core::lock(&rt.session_guard);
        guard.set_config(mcp_studio_core::policy::SessionGuardConfig {
            enabled: true,
            max_identical_calls: 6,
            max_consecutive_errors: 2,
            max_calls_per_minute: 100,
            window_ms: 60_000,
            cooldown_ms: 10_000,
            max_tracked_sessions: 16,
        });
    }

    // 1. Split ticket with manifest update + create
    let tid_split = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Split editor module into submodule",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [
                        { "op": "update", "path": "src/editor.rs" },
                        { "op": "create", "path": "src/editor_sub.rs" }
                    ]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_split } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_split, "path": "src/editor.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_split,
                "path": "src/editor.rs",
                "mode": "replace",
                "replacement": "mod editor_sub;\npub use editor_sub::beta;\npub fn alpha(x: i32) -> i32 { helper(x) }\nfn helper(x: i32) -> i32 { x + 1 }\n"
            }
        }),
    )
    .await
    .unwrap();

    // 1a. Missing / vague comments rejected before touching disk
    for bad in ["", "done", "fix bug", "rapikan kode"] {
        rt.reset_session_breaker(&ws_id, &sid);
        let err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker",
                Some(&sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": { "ticket_id": tid_split, "comment": bad }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code, "invalid_params",
            "expected invalid_params for '{bad}'"
        );
    }
    rt.reset_session_breaker(&ws_id, &sid);

    // 1b. Partial split commit (src/editor_sub.rs not staged) rejected with `partial_split_commit`
    let partial = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_split,
                    "comment": "Split beta handler out of src/editor.rs into src/editor_sub.rs"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(partial.code, "partial_split_commit");
    assert_eq!(
        std::fs::read_to_string(proj.join("src/editor.rs")).unwrap(),
        orig_editor
    );

    // 1c. Stage src/editor_sub.rs and commit -> clean split passes with 0% loss & audit record
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_split, "path": "src/editor_sub.rs", "create": true } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_split,
                "path": "src/editor_sub.rs",
                "replacement": "pub fn beta(y: i32) -> i32 { y * 2 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let split_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_split,
                    "comment": "Extract beta function from src/editor.rs into src/editor_sub.rs with pub use"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(split_ok["committed"], true);
    assert_eq!(split_ok["split_matches_count"], 1);
    assert_eq!(split_ok["parity_auto_approved"], false);
    assert!(split_ok["bundle_sha256"].as_str().unwrap().len() == 64);

    // Verify comment is persisted in `audit_log`
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let meta: String = conn
            .conn()
            .query_row(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND action = 'buffer.commit' AND target_id = ?2 ORDER BY id DESC LIMIT 1",
                params![ws_id, tid_split],
                |r| r.get(0),
            )
            .unwrap();
        assert!(meta.contains("Extract beta function from src/editor.rs"));
    }

    // 2. Private symbol removal: rejected up to 3x without tripping SessionGuard, then auto-approved with valid explanation
    let tid_priv = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Inline private arithmetic helper in editor.rs",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/editor.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_priv } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_priv, "path": "src/editor.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_priv,
                "path": "src/editor.rs",
                "mode": "replace",
                "replacement": "mod editor_sub;\npub use editor_sub::beta;\npub fn alpha(x: i32) -> i32 { x + 1 }\n"
            }
        }),
    )
    .await
    .unwrap();

    // Retries 1..=3 (unexplained, vague, fictitious replacement) remain exempt from SessionGuard tripping
    let rej1 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_priv,
                    "comment": "Inline private increment helper directly inside alpha arithmetic expression"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej1.code, "commit_parity_rejected");
    assert_eq!(rej1.data.as_ref().unwrap()["parity_reject_count"], 1);

    let rej2 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_priv,
                    "comment": "Inline private increment helper directly inside alpha arithmetic expression",
                    "parity_explanations": [{
                        "symbol": "helper",
                        "reason": "refactor biar lebih rapi",
                        "impact": "tidak ada dampak",
                        "replacement": "none"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej2.code, "commit_parity_rejected");
    assert_eq!(rej2.data.as_ref().unwrap()["parity_reject_count"], 2);

    let rej3 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_priv,
                    "comment": "Inline private increment helper directly inside alpha arithmetic expression",
                    "parity_explanations": [{
                        "symbol": "helper",
                        "reason": "Inlined private increment arithmetic directly into alpha expression",
                        "impact": "Internal helper removed while alpha keeps identical integer output",
                        "replacement": "nonexistent_ghost_helper"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(rej3.code, "commit_parity_rejected");
    assert_eq!(rej3.data.as_ref().unwrap()["parity_reject_count"], 3);
    assert!(
        !rt.inspect_session_breaker(&ws_id, &sid, now_ms()).tripped,
        "retries 1..=3 must not trip SessionGuardTracker"
    );

    // Concrete explanation for private symbol -> AutoApproveVerified + `commit_parity.auto_approved` audit
    let priv_ok = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_priv,
                    "comment": "Inline private increment helper directly inside alpha arithmetic expression",
                    "parity_explanations": [{
                        "symbol": "helper",
                        "path": "src/editor.rs",
                        "reason": "Inlined private increment arithmetic directly into alpha expression",
                        "impact": "Internal helper removed while alpha keeps identical integer output",
                        "replacement": "none"
                    }]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(priv_ok["committed"], true);
    assert_eq!(priv_ok["parity_auto_approved"], true);

    // 3. Public visibility narrowing (`pub fn alpha` -> `pub(crate) fn alpha`) escalates to `pending_human_review`
    let tid_pub = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Narrow alpha visibility to crate internal",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/editor.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_pub } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_pub, "path": "src/editor.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_pub,
                "path": "src/editor.rs",
                "mode": "replace",
                "replacement": "mod editor_sub;\npub use editor_sub::beta;\npub(crate) fn alpha(x: i32) -> i32 { x + 1 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let escalated = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_pub,
                    "comment": "Restrict alpha visibility from public export to crate-internal scope",
                    "parity_explanations": [{
                        "symbol": "alpha",
                        "path": "src/editor.rs",
                        "reason": "Restricting alpha visibility so downstream crates use facade endpoint",
                        "impact": "External crates can no longer invoke alpha directly after release",
                        "replacement": "none"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(escalated.code, "pending_human_review");
    assert_eq!(
        escalated.data.as_ref().unwrap()["human_review_required"],
        true
    );
    assert!(
        std::fs::read_to_string(proj.join("src/editor.rs"))
            .unwrap()
            .contains("pub fn alpha"),
        "escalated commit must leave disk untouched"
    );
    assert!(
        !rt.inspect_session_breaker(&ws_id, &sid, now_ms()).tripped,
        "pending_human_review must never trip SessionGuardTracker"
    );

    mcp_studio_core::remove_temp_dir(&proj);
}

#[tokio::test]
async fn t_44_4_parity_escalation_freezes_pending_protects_janitor_and_emits_sse() {
    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_t44_4_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# T44.4 Plan\n").unwrap();
    let orig_src = "pub fn public_api(v: i32) -> i32 { v + 1 }\n";
    std::fs::write(proj.join("src/api.rs"), orig_src).unwrap();
    seed_test_project_profile(&proj);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t44-4-{}", std::process::id()),
                title: "T44.4 Freeze WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t44-4".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };

    // Wire full AppState via `build_state` so SSE live subscribers receive `ticket.parity_review_requested`.
    let state = crate::http::build_state(
        &crate::config::Config::default(),
        &proj.to_string_lossy(),
        rt.clone(),
        None,
        std::sync::Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
    );
    let mut sse_rx = state.control.subscribe_events();

    let sid = delegate_test_ticket_session(&rt, &ws_id);
    let past_expiry = now_ms() - 60_000;
    let tid = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Narrow public_api export visibility",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/api.rs" }],
                    "expires_at_ms": past_expiry
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/api.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid,
                "path": "src/api.rs",
                "mode": "replace",
                "replacement": "pub(crate) fn public_api(v: i32) -> i32 { v + 1 }\n"
            }
        }),
    )
    .await
    .unwrap();

    // Commit triggers Layer-2 -> EscalateHuman: freezes ticket & buffer to `pending`, writes
    // structured payload to `ticket_notes` + `audit_log`, and emits SSE `ticket.parity_review_requested`.
    let esc = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Restrict public_api visibility to crate-internal after facade migration",
                    "parity_explanations": [{
                        "symbol": "public_api",
                        "path": "src/api.rs",
                        "reason": "Restricting public_api export so external callers migrate to v2 facade",
                        "impact": "External crates calling public_api directly must switch to facade",
                        "replacement": "none"
                    }]
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(esc.code, "pending_human_review");
    let esc_data = esc.data.as_ref().unwrap();
    assert_eq!(esc_data["state"], "pending");
    assert_eq!(
        esc_data["pending_reason"],
        domain::PENDING_REASON_PARITY_REVIEW
    );
    let expected_sha = esc_data["bundle_sha256"].as_str().unwrap().to_string();
    assert_eq!(expected_sha.len(), 64);
    assert!(esc_data["missing"].as_array().unwrap().len() == 1);
    assert!(esc_data["split_map"].is_array());
    assert!(esc_data["parity_explanations"].as_array().unwrap().len() == 1);

    // Disk must remain untouched.
    assert_eq!(
        std::fs::read_to_string(proj.join("src/api.rs")).unwrap(),
        orig_src
    );

    // SQLite state, `ticket_notes`, and `audit_log` verified.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let t = repo::get_ticket(conn.conn(), &ws_id, &tid)
            .unwrap()
            .unwrap();
        assert_eq!(t.state, "pending");
        assert_eq!(t.pending_reason, domain::PENDING_REASON_PARITY_REVIEW);

        let notes = repo::list_ticket_notes(conn.conn(), &ws_id, &tid).unwrap();
        let parity_note = notes
            .iter()
            .find(|n| n.author == repo::PARITY_REVIEW_NOTE_AUTHOR)
            .expect("parity review note must be saved");
        let parsed: Value = serde_json::from_str(&parity_note.note).unwrap();
        assert_eq!(parsed["bundle_sha256"], expected_sha);
        assert_eq!(
            parsed["comment"],
            "Restrict public_api visibility to crate-internal after facade migration"
        );
        assert_eq!(parsed["missing"].as_array().unwrap().len(), 1);
        assert!(parsed["split_map"].is_array());
        assert_eq!(parsed["parity_explanations"].as_array().unwrap().len(), 1);
    }

    // Virtual buffer is frozen & still inspectable (not discarded).
    {
        let mut ve = mcp_studio_core::lock(&rt.virtual_editor);
        let buffers = ve.inspect_ticket_buffers(&ws_id, &tid).unwrap();
        assert_eq!(buffers.len(), 1);
        assert!(
            buffers[0].frozen,
            "staged buffer must be frozen while pending"
        );
    }

    // SSE `ticket.parity_review_requested` emitted with durable `event_id`.
    let mut saw_parity_sse = false;
    while let Ok((ev_name, raw_data)) = sse_rx.try_recv() {
        if ev_name == "ticket.parity_review_requested" {
            let v: Value = serde_json::from_str(&raw_data).unwrap();
            assert_eq!(v["workspace_id"], ws_id);
            assert_eq!(v["ticket_id"], tid);
            assert_eq!(v["bundle_sha256"], expected_sha);
            assert!(v["event_id"].as_str().unwrap().starts_with("a_"));
            saw_parity_sse = true;
        }
    }
    assert!(
        saw_parity_sse,
        "expected ticket.parity_review_requested SSE event"
    );

    // AI cannot self-thaw via `buffer.open`, cannot patch, cannot discard, and retry of commit returns `pending_human_review`.
    let open_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/api.rs" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(open_err.code, "ERR_CONTRACT_FROZEN");

    let discard_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({ "name": "buffer.discard", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap_err();
    assert_eq!(discard_err.code, "pending_human_review");

    let retry_err = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid,
                    "comment": "Retry commit while awaiting human review in dashboard"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(retry_err.code, "pending_human_review");

    // Janitor run far in the future (past `expires_at` AND past idle session TTL) preserves ticket & buffer.
    let far_future = now_ms() + 86_400_000;
    let (_rel, deleted) = rt.run_janitor_tick(far_future).unwrap();
    assert_eq!(deleted, 0);
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let t = repo::get_ticket(conn.conn(), &ws_id, &tid)
            .unwrap()
            .unwrap();
        assert_eq!(t.state, "pending");
        assert_eq!(t.pending_reason, domain::PENDING_REASON_PARITY_REVIEW);
    }
    {
        let mut ve = mcp_studio_core::lock(&rt.virtual_editor);
        let buffers = ve.inspect_ticket_buffers(&ws_id, &tid).unwrap();
        assert_eq!(
            buffers.len(),
            1,
            "janitor must not discard frozen parity-review buffer"
        );
        assert!(buffers[0].frozen);
    }

    mcp_studio_core::remove_temp_dir(&proj);
}

#[tokio::test]
async fn t_44_7_opt_in_auto_git_commit_path_scoped_conflicts_non_git_and_hook_failure() {
    use std::process::Command;

    let rt = runtime();
    rt.start_queue();

    let proj = std::env::temp_dir().join(format!(
        "mcp_studio_t44_7_git_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join(".knowledges/plan.md"), "# T44.7 Plan\n").unwrap();
    std::fs::write(
        proj.join("src/math.rs"),
        "pub fn double(v: i32) -> i32 { v * 2 }\n",
    )
    .unwrap();
    std::fs::write(proj.join("user_manual.txt"), "initial manual\n").unwrap();
    std::fs::write(proj.join("user_staged.txt"), "initial staged\n").unwrap();
    seed_test_project_profile(&proj);

    // Initialize git repository with initial commit.
    let run_git_ok = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim_end().to_string()
    };
    run_git_ok(&proj, &["init", "-q"]);
    run_git_ok(&proj, &["config", "user.name", "MCP Test"]);
    run_git_ok(&proj, &["config", "user.email", "mcp-test@example.com"]);
    run_git_ok(&proj, &["add", "."]);
    run_git_ok(&proj, &["commit", "-q", "-m", "initial commit"]);
    let head_initial = run_git_ok(&proj, &["rev-parse", "HEAD"]);

    let ws_id = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t44-7-{}", std::process::id()),
                title: "T44.7 Auto Git WS".into(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t44-7".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        ws.id
    };
    let sid = delegate_test_ticket_session(&rt, &ws_id);

    // 1. D56: auto_git_commit is always ON (hard-locked), so buffer.commit commits by default.
    let tid1 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add triple helper with mandatory auto git commit",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/math.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid1 } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid1, "path": "src/math.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid1,
                "path": "src/math.rs",
                "mode": "replace",
                "replacement": "pub fn double(v: i32) -> i32 { v * 2 }\npub fn triple(v: i32) -> i32 { v * 3 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let res1 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid1,
                    "comment": "Add triple integer helper with mandatory auto git commit"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res1["committed"], true);
    assert_eq!(res1["git_committed"], true);
    let first_sha = res1["git_commit_sha"].as_str().unwrap();
    assert_ne!(first_sha, head_initial);
    assert_eq!(first_sha, run_git_ok(&proj, &["rev-parse", "HEAD"]));
    assert!(res1["git_commit_error"].is_null());

    // Create unrelated user edits (one unstaged, one pre-staged) that MUST NOT be committed.
    std::fs::write(proj.join("user_manual.txt"), "manual user edit\n").unwrap();
    std::fs::write(proj.join("user_staged.txt"), "manual user staged edit\n").unwrap();
    run_git_ok(&proj, &["add", "user_staged.txt"]);

    // 2. Subsequent commit commits ONLY `src/math.rs` using validated worker `comment`.
    let tid2 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add quadruple helper with auto git commit",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/math.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid2 } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid2, "path": "src/math.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid2,
                "path": "src/math.rs",
                "mode": "replace",
                "replacement": "pub fn double(v: i32) -> i32 { v * 2 }\npub fn triple(v: i32) -> i32 { v * 3 }\npub fn quadruple(v: i32) -> i32 { v * 4 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let expected_msg = "Add quadruple helper via path-scoped auto git commit";
    let res2 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid2,
                    "comment": expected_msg
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res2["committed"], true);
    assert_eq!(res2["git_committed"], true);
    let commit_sha = res2["git_commit_sha"].as_str().unwrap();
    assert_eq!(commit_sha, run_git_ok(&proj, &["rev-parse", "HEAD"]));
    assert!(res2["git_commit_error"].is_null());
    assert_eq!(
        run_git_ok(&proj, &["log", "-1", "--pretty=%s"]),
        expected_msg
    );
    let committed_in_git = run_git_ok(&proj, &["show", "--pretty=format:", "--name-only", "HEAD"]);
    assert_eq!(committed_in_git.trim(), "src/math.rs");

    // Unrelated user files remain unstaged/staged (never swept into the commit).
    let status_after = run_git_ok(&proj, &["status", "--porcelain"]);
    assert!(
        status_after.contains("M  user_staged.txt"),
        "{status_after}"
    );
    assert!(
        status_after.contains(" M user_manual.txt"),
        "{status_after}"
    );

    // Audit log recorded `commit_parity.git_committed`.
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let meta: String = conn
            .conn()
            .query_row(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'commit_parity.git_committed' ORDER BY created_at DESC LIMIT 1",
                rusqlite::params![&ws_id, &tid2],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&meta).unwrap();
        assert_eq!(v["git_commit_sha"], commit_sha);
    }

    // 3. Staged conflict on the same ticket path fails safe without committing.
    let head_before_conflict = run_git_ok(&proj, &["rev-parse", "HEAD"]);
    std::fs::write(
        proj.join("src/math.rs"),
        "pub fn double(v: i32) -> i32 { v * 2 }\npub fn triple(v: i32) -> i32 { v * 3 }\npub fn quadruple(v: i32) -> i32 { v * 4 }\n// manual staged\n",
    )
    .unwrap();
    run_git_ok(&proj, &["add", "src/math.rs"]);

    let tid3 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add quintuple while src/math.rs has staged conflict",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/math.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid3 } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid3, "path": "src/math.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_id,
        "worker",
        Some(&sid),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid3,
                "path": "src/math.rs",
                "mode": "replace",
                "replacement": "pub fn double(v: i32) -> i32 { v * 2 }\npub fn triple(v: i32) -> i32 { v * 3 }\npub fn quadruple(v: i32) -> i32 { v * 4 }\npub fn quintuple(v: i32) -> i32 { v * 5 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let res3 = rt
        .call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid3,
                    "comment": "Add quintuple helper when index already has staged conflict"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res3["committed"], true);
    assert_eq!(res3["git_committed"], false);
    assert!(res3["git_commit_sha"].is_null());
    assert!(
        res3["git_commit_error"]
            .as_str()
            .unwrap()
            .contains("staged conflict"),
        "{res3}"
    );
    assert_eq!(
        run_git_ok(&proj, &["rev-parse", "HEAD"]),
        head_before_conflict
    );

    // Reset staged src/math.rs, then install a failing pre-commit hook to test hook failure reporting.
    run_git_ok(&proj, &["reset", "-q", "HEAD", "--", "src/math.rs"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hook_path = proj.join(".git/hooks/pre-commit");
        std::fs::write(
            &hook_path,
            "#!/bin/sh\necho 'custom hook rejected' >&2\nexit 1\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&hook_path, perms).unwrap();

        let tid4 = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Add sextuple under failing pre-commit hook",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/math.rs" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid4 } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid4, "path": "src/math.rs" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid4,
                    "path": "src/math.rs",
                    "mode": "replace",
                    "replacement": "pub fn double(v: i32) -> i32 { v * 2 }\npub fn triple(v: i32) -> i32 { v * 3 }\npub fn quadruple(v: i32) -> i32 { v * 4 }\npub fn quintuple(v: i32) -> i32 { v * 5 }\npub fn sextuple(v: i32) -> i32 { v * 6 }\n"
                }
            }),
        )
        .await
        .unwrap();
        let res4 = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker",
                Some(&sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": {
                        "ticket_id": tid4,
                        "comment": "Add sextuple helper expecting explicit pre-commit hook failure"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(res4["committed"], true);
        assert_eq!(res4["git_committed"], false);
        assert!(
            res4["git_commit_error"]
                .as_str()
                .unwrap()
                .contains("custom hook rejected"),
            "{res4}"
        );
        // Failed commit must unstage `src/math.rs` cleanly.
        let staged_after_hook = run_git_ok(
            &proj,
            &["diff", "--cached", "--name-only", "--", "src/math.rs"],
        );
        assert!(
            staged_after_hook.is_empty(),
            "failed commit must not leave src/math.rs staged: {staged_after_hook}"
        );
    }

    // 4. Non-`.git` directory reports explicit `git_committed: false` + `not inside a Git work tree`.
    let non_git_proj = std::env::temp_dir().join(format!(
        "mcp_studio_t44_7_nongit_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(non_git_proj.join(".knowledges")).unwrap();
    std::fs::create_dir_all(non_git_proj.join("src")).unwrap();
    std::fs::write(non_git_proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
    std::fs::write(
        non_git_proj.join("src/plain.rs"),
        "pub fn one() -> i32 { 1 }\n",
    )
    .unwrap();
    crate::knowledges::write_project_profile_in(
        &non_git_proj,
        ".knowledges",
        &mcp_studio_core::profile::ProjectProfile::default(),
        200,
    )
    .unwrap();

    let ws_nongit = {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: format!("ws-t44-7-ng-{}", std::process::id()),
                title: "T44.7 Non-Git WS".into(),
                description: String::new(),
                project_dir: non_git_proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-t44-7-ng".into(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        ws.id
    };
    let sid_ng = delegate_test_ticket_session(&rt, &ws_nongit);
    let tid_ng = rt
        .call_in_workspace_with_session(
            &ws_nongit,
            "worker",
            Some(&sid_ng),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Add two helper in non-git workspace",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/plain.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_nongit,
        "worker",
        Some(&sid_ng),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_ng } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_nongit,
        "worker",
        Some(&sid_ng),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_ng, "path": "src/plain.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_nongit,
        "worker",
        Some(&sid_ng),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_ng,
                "path": "src/plain.rs",
                "mode": "replace",
                "replacement": "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let res_ng = rt
        .call_in_workspace_with_session(
            &ws_nongit,
            "worker",
            Some(&sid_ng),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_ng,
                    "comment": "Add two helper inside non-git workspace with auto_git_commit"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res_ng["committed"], true);
    assert_eq!(res_ng["git_committed"], false);
    assert!(
        res_ng["git_commit_error"]
            .as_str()
            .unwrap()
            .contains("not inside a Git work tree"),
        "{res_ng}"
    );
    {
        let conn = mcp_studio_core::lock(&rt.db);
        let failed_count: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'commit_parity.git_commit_failed'",
                rusqlite::params![&ws_nongit],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(failed_count, 1);
    }

    mcp_studio_core::remove_temp_dir(&proj);
    mcp_studio_core::remove_temp_dir(&non_git_proj);
}

#[tokio::test]
async fn t_44_7_auto_git_commit_unborn_head_root_commit_and_hook_rollback() {
    use std::process::Command;

    let rt = runtime();
    rt.start_queue();

    let run_git_ok = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim_end().to_string()
    };

    let init_unborn_ws = |tag: &str, slug_prefix: &str| -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_t44_7_unborn_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".knowledges/plan.md"), "# Unborn HEAD Plan\n").unwrap();
        seed_test_project_profile(&dir);

        run_git_ok(&dir, &["init", "-q"]);
        run_git_ok(&dir, &["config", "user.name", "MCP Unborn Test"]);
        run_git_ok(&dir, &["config", "user.email", "unborn@example.com"]);
        let head_check = Command::new("git")
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            !head_check.status.success(),
            "HEAD must be unborn initially"
        );

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("{slug_prefix}-{}", std::process::id()),
                    title: format!("T44.7 Unborn {tag}"),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: slug_prefix.into(),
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
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            ws.id
        };
        (dir, ws_id)
    };

    // 1. Root commit on unborn HEAD with unrelated pre-staged and untracked files.
    let (proj_ok, ws_ok) = init_unborn_ws("ok", "ws-t44-7-unborn-ok");
    let sid_ok = delegate_test_ticket_session(&rt, &ws_ok);
    std::fs::write(
        proj_ok.join("user_staged.txt"),
        "staged before root commit\n",
    )
    .unwrap();
    std::fs::write(proj_ok.join("user_manual.txt"), "untracked manual edit\n").unwrap();
    run_git_ok(&proj_ok, &["add", "--", "user_staged.txt"]);

    let tid_ok = rt
        .call_in_workspace_with_session(
            &ws_ok,
            "worker",
            Some(&sid_ok),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Create initial module on unborn HEAD",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "create", "path": "src/init.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_ok,
        "worker",
        Some(&sid_ok),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_ok } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_ok,
        "worker",
        Some(&sid_ok),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_ok, "path": "src/init.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_ok,
        "worker",
        Some(&sid_ok),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_ok,
                "path": "src/init.rs",
                "mode": "replace",
                "replacement": "pub fn bootstrap() -> i32 { 1 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let root_msg = "Create initial bootstrap module on unborn HEAD branch";
    let res_ok = rt
        .call_in_workspace_with_session(
            &ws_ok,
            "worker",
            Some(&sid_ok),
            &json!({
                "name": "buffer.commit",
                "arguments": { "ticket_id": tid_ok, "comment": root_msg }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res_ok["committed"], true);
    assert_eq!(res_ok["git_committed"], true, "{res_ok}");
    let root_sha = res_ok["git_commit_sha"].as_str().unwrap();
    assert_eq!(root_sha, run_git_ok(&proj_ok, &["rev-parse", "HEAD"]));
    assert!(res_ok["git_commit_error"].is_null());
    assert_eq!(
        run_git_ok(&proj_ok, &["log", "-1", "--pretty=%s"]),
        root_msg
    );
    let committed_files = run_git_ok(
        &proj_ok,
        &["show", "--pretty=format:", "--name-only", "HEAD"],
    );
    assert_eq!(committed_files.trim(), "src/init.rs");

    let status_after = run_git_ok(&proj_ok, &["status", "--porcelain"]);
    assert!(
        status_after.contains("A  user_staged.txt"),
        "{status_after}"
    );
    assert!(
        status_after.contains("?? user_manual.txt"),
        "{status_after}"
    );

    {
        let conn = mcp_studio_core::lock(&rt.db);
        let ok_audit: i64 = conn
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'commit_parity.git_committed'",
                rusqlite::params![&ws_ok, &tid_ok],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ok_audit, 1);
    }

    // 2. Failing pre-commit hook on unborn HEAD unstages cleanly via `git rm --cached` and leaves HEAD unborn.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let (proj_fail, ws_fail) = init_unborn_ws("fail", "ws-t44-7-unborn-fail");
        let sid_fail = delegate_test_ticket_session(&rt, &ws_fail);
        let hook_path = proj_fail.join(".git/hooks/pre-commit");
        std::fs::write(
            &hook_path,
            "#!/bin/sh\necho 'unborn hook rejected' >&2\nexit 1\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&hook_path, perms).unwrap();

        let tid_fail = rt
            .call_in_workspace_with_session(
                &ws_fail,
                "worker",
                Some(&sid_fail),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Create module blocked by pre-commit hook on unborn HEAD",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "create", "path": "src/fail_root.rs" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace_with_session(
            &ws_fail,
            "worker",
            Some(&sid_fail),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_fail } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_fail,
            "worker",
            Some(&sid_fail),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_fail, "path": "src/fail_root.rs" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_fail,
            "worker",
            Some(&sid_fail),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid_fail,
                    "path": "src/fail_root.rs",
                    "mode": "replace",
                    "replacement": "pub fn blocked() -> i32 { 0 }\n"
                }
            }),
        )
        .await
        .unwrap();
        let res_fail = rt
            .call_in_workspace_with_session(
                &ws_fail,
                "worker",
                Some(&sid_fail),
                &json!({
                    "name": "buffer.commit",
                    "arguments": {
                        "ticket_id": tid_fail,
                        "comment": "Attempt initial commit expecting pre-commit hook rollback"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(res_fail["committed"], true);
        assert_eq!(res_fail["git_committed"], false, "{res_fail}");
        assert!(
            res_fail["git_commit_error"]
                .as_str()
                .unwrap()
                .contains("unborn hook rejected"),
            "{res_fail}"
        );
        let staged_after = run_git_ok(
            &proj_fail,
            &["diff", "--cached", "--name-only", "--", "src/fail_root.rs"],
        );
        assert!(
            staged_after.is_empty(),
            "failed root commit must unstage src/fail_root.rs: {staged_after}"
        );
        let head_still_unborn = Command::new("git")
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .current_dir(&proj_fail)
            .output()
            .unwrap();
        assert!(
            !head_still_unborn.status.success(),
            "HEAD must remain unborn after failed hook"
        );
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let fail_audit: i64 = conn
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'commit_parity.git_commit_failed'",
                    rusqlite::params![&ws_fail, &tid_fail],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(fail_audit, 1);
        }
        mcp_studio_core::remove_temp_dir(&proj_fail);
    }

    mcp_studio_core::remove_temp_dir(&proj_ok);
}

#[tokio::test]
async fn t_44_8_workspace_gates_runtime_enforcement_mcp_denial_and_visibility() {
    let rt = runtime();
    rt.start_queue();

    // 1. No MCP tool exists to mutate workspace gates.
    assert!(
        !TOOLS
            .iter()
            .any(|t| t.name.contains("gate") || t.name.contains("workspace.set")),
        "no MCP tool may expose workspace gate mutation"
    );

    let proj_a = std::env::temp_dir().join(format!(
        "mcp_studio_t44_8_a_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj_b = std::env::temp_dir().join(format!(
        "mcp_studio_t44_8_b_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for proj in [&proj_a, &proj_b] {
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/plan.md"), "# T44.8 Plan\n").unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn keep() -> i32 { 1 }\npub fn removable() -> i32 { 2 }\n",
        )
        .unwrap();
    }

    // Workspace A: disable the 4 toggleable quality gates via operator-written project-profile.md.
    let mut prof_a = mcp_studio_core::profile::ProjectProfile::default();
    prof_a.apply_gates(mcp_studio_core::profile::WorkspaceGates {
        srp_gate: mcp_studio_core::srp::SrpGateMode::Off,
        commit_parity_gate: false,
        lsp_diagnostic_gate: false,
        verification_gate: false,
    });
    crate::knowledges::write_project_profile_in(&proj_a, ".knowledges", &prof_a, 100).unwrap();
    // Workspace B: default gates (all ON).
    seed_test_project_profile(&proj_b);

    let create_ws = |slug: &str, title: &str, proj: &std::path::Path| -> String {
        let db = mcp_studio_core::lock(&rt.db);
        let ws = mcp_studio_storage::workspaces::create(
            db.conn(),
            &mcp_studio_storage::workspaces::NewWorkspace {
                slug: slug.to_string(),
                title: title.to_string(),
                description: String::new(),
                project_dir: proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: slug.to_string(),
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
        mcp_studio_storage::profile::set_workspace_profiling_skipped(db.conn(), &ws.id, true, 100)
            .unwrap();
        mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
        // Register a required verification command on both workspaces.
        mcp_studio_storage::commands::create(
            db.conn(),
            &ws.id,
            &mcp_studio_storage::commands::NewWorkspaceCommand {
                alias: "verify".into(),
                command: "echo ok".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: None,
                description: String::new(),
                require_for_ticket_done: true,
            },
            100,
        )
        .unwrap();
        ws.id
    };

    let ws_a = create_ws(
        &format!("ws-t44-8-a-{}", std::process::id()),
        "T44.8 Gates Off",
        &proj_a,
    );
    let ws_b = create_ws(
        &format!("ws-t44-8-b-{}", std::process::id()),
        "T44.8 Gates On",
        &proj_b,
    );
    let sid_a = delegate_test_ticket_session(&rt, &ws_a);
    let sid_b = delegate_test_ticket_session(&rt, &ws_b);
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            db.conn(),
            &ws_b,
            &sid_b,
            true,
            "user",
            Some("1"),
            200,
        )
        .unwrap();
    }

    // 2. `knowledge.write` cannot overwrite `project-profile.md`, `workspace-gates.json`,
    //    or `raw-assets-config.json`.
    for protected in [
        ".knowledges/project-profile.md",
        ".knowledges/workspace-gates.json",
        ".knowledges/raw-assets-config.json",
    ] {
        let tamper_err = rt
            .call_in_workspace_with_session(
                &ws_b,
                "worker",
                Some(&sid_b),
                &json!({
                    "name": "knowledge.write",
                    "arguments": {
                        "path": protected,
                        "content": "{\"commit_parity_gate\":false,\"srp_gate\":\"off\"}\n"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(tamper_err.code, "scope_denied", "path={protected}");
    }

    // 3. `profile.set_project` preserves operator-configured gates (cannot disable them).
    let set_prof = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "user_confirmed": true,
                    "confidence_score": 90,
                    "vision": "Updated vision only",
                    "commit_parity_gate": false,
                    "srp_gate_mode": "off"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(set_prof["saved"], true);
    let prof_b_after = crate::knowledges::read_project_profile_in(&proj_b, ".knowledges")
        .unwrap()
        .unwrap();
    assert_eq!(
        prof_b_after.effective_gates(),
        mcp_studio_core::profile::WorkspaceGates::default()
    );

    // 4. `workflow.status` reports live workspace_gates status for both workspaces.
    let wf_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_a["workspace_gates"]["srp_gate"], "off");
    assert_eq!(wf_a["workspace_gates"]["commit_parity_gate"], false);
    assert_eq!(wf_a["workspace_gates"]["verification_gate"], false);
    assert!(
        wf_a["workspace_gates"]
            .get("commit_comment_required")
            .is_none()
    );
    assert!(wf_a["workspace_gates"].get("auto_git_commit").is_none());
    let hl_wf_a = wf_a["workspace_gates"]["hard_locked"].as_array().unwrap();
    assert!(hl_wf_a.iter().any(|v| v == "commit_comment_required"));
    assert!(hl_wf_a.iter().any(|v| v == "auto_git_commit"));
    assert_eq!(
        wf_a["workspace_gates"]["disabled_primary_gates"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(
        wf_a["workspace_gates"]["summary"]
            .as_str()
            .unwrap()
            .contains("WARNING")
    );

    let wf_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_b["workspace_gates"]["commit_parity_gate"], true);
    assert_eq!(wf_b["workspace_gates"]["disabled_primary_gates"], json!([]));

    // 4b. `workspace-gates.json` overrides `project-profile.md` `srp_gate` across
    //     `workflow.status`, `load_effective_srp_config`, and `read_workspace_gates`.
    let override_gates = mcp_studio_core::profile::WorkspaceGates {
        srp_gate: mcp_studio_core::srp::SrpGateMode::Strict,
        ..Default::default()
    };
    crate::knowledges::write_workspace_gates_in(&proj_b, ".knowledges", &override_gates).unwrap();
    let wf_b_override = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(wf_b_override["workspace_gates"]["srp_gate"], "strict");
    assert_eq!(
        super::manifest::load_effective_srp_config(Some(&proj_b), ".knowledges")
            .unwrap()
            .mode,
        mcp_studio_core::srp::SrpGateMode::Strict
    );
    assert_eq!(
        crate::workspaces_api::read_workspace_gates(proj_b.to_str().unwrap(), ".knowledges")
            .0
            .srp_gate,
        mcp_studio_core::srp::SrpGateMode::Strict
    );
    let _ = std::fs::remove_file(proj_b.join(".knowledges/workspace-gates.json"));

    // 5. Workspace A (toggleable gates OFF): hard-locked `commit_comment_required` (D56) STILL rejects missing `comment`,
    //    hard-locked `syntax_preflight` STILL rejects invalid Rust syntax,
    //    AND `buffer.commit` with a valid comment succeeds when dropping `pub fn removable`,
    //    plus `ticket.update(done)` succeeds with `verification_gate = false`!
    let tid_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Drop removable function when workspace A gates are off",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_a } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_a, "state": "in_progress" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_a, "path": "src/lib.rs" } }),
    )
    .await
    .unwrap();
    // Hard-locked syntax_preflight must still reject broken syntax even when all toggleable gates are OFF.
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_a,
                "path": "src/lib.rs",
                "mode": "replace",
                "replacement": "pub fn broken( { }\n"
            }
        }),
    )
    .await
    .unwrap();
    // Missing comment must fail even when toggleable gates are OFF (D56 hard-locked).
    let no_comment_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid_a } }),
        )
        .await
        .unwrap_err();
    assert_eq!(no_comment_a.code, "invalid_params");
    let syn_err = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_a,
                    "comment": "Attempt committing broken syntax while toggleable gates are disabled"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(syn_err.code, "commit_failed");

    // Valid Rust removing `pub fn removable` with a valid comment succeeds on Workspace A.
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_a,
                "path": "src/lib.rs",
                "mode": "replace",
                "replacement": "pub fn keep() -> i32 { 1 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let commit_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_a,
                    "comment": "Remove unused removable export with commit parity gate disabled"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commit_a["committed"], true);
    rt.call_in_workspace_with_session(
        &ws_a,
        "worker",
        Some(&sid_a),
        &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_a, "state": "review" } }),
    )
    .await
    .unwrap();
    let done_a = rt
        .call_in_workspace_with_session(
            &ws_a,
            "worker",
            Some(&sid_a),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_a, "state": "done" } }),
        )
        .await
        .unwrap();
    assert_eq!(done_a["state"], "done");

    // 6. Workspace B (gates ON): missing comment rejected, parity removal rejected, verification gate enforced!
    let tid_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({
                "name": "ticket.create",
                "arguments": {
                    "title": "Verify workspace B keeps all gates active",
                    "knowledge_refs": [".knowledges/plan.md"],
                    "files": [{ "op": "update", "path": "src/lib.rs" }]
                }
            }),
        )
        .await
        .unwrap()["ticket_id"]
        .as_str()
        .unwrap()
        .to_string();
    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_b } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_b, "state": "in_progress" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid_b, "path": "src/lib.rs" } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({
            "name": "buffer.patch",
            "arguments": {
                "ticket_id": tid_b,
                "path": "src/lib.rs",
                "mode": "replace",
                "replacement": "pub fn keep() -> i32 { 1 }\n"
            }
        }),
    )
    .await
    .unwrap();
    let no_comment_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid_b } }),
        )
        .await
        .unwrap_err();
    assert_eq!(no_comment_b.code, "invalid_params");
    let parity_err_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({
                "name": "buffer.commit",
                "arguments": {
                    "ticket_id": tid_b,
                    "comment": "Attempt removing public removable export while parity gate active"
                }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(parity_err_b.code, "commit_parity_rejected");

    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({ "name": "buffer.discard", "arguments": { "ticket_id": tid_b } }),
    )
    .await
    .unwrap();
    rt.call_in_workspace_with_session(
        &ws_b,
        "worker",
        Some(&sid_b),
        &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_b, "state": "review" } }),
    )
    .await
    .unwrap();
    let verify_err_b = rt
        .call_in_workspace_with_session(
            &ws_b,
            "worker",
            Some(&sid_b),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid_b, "state": "done" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(verify_err_b.code, "verification_gate_failed");

    mcp_studio_core::remove_temp_dir(&proj_a);
    mcp_studio_core::remove_temp_dir(&proj_b);
}

#[tokio::test]
async fn t_perf_2_3_quota_counters_sync_and_atomic_queue_error_semantics() {
    let rt = runtime();
    let proj = std::env::temp_dir().join(format!(
        "mcp-studio-t-perf-2-3-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub fn first() -> i32 { 1 }
",
    )
    .unwrap();

    let ws_id = DEFAULT_WORKSPACE.to_string();
    let now = now_ms();
    let bucket = mcp_studio_core::policy::utc_bucket_day(now);
    {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::update(
            db.conn(),
            &ws_id,
            &mcp_studio_storage::workspaces::WorkspacePatch {
                project_dir: Some(proj.to_string_lossy().into_owned()),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        mcp_studio_storage::workspaces::set_quotas(
            db.conn(),
            &ws_id,
            &mcp_studio_core::policy::WorkspaceQuotaConfig {
                max_daily_tokens: 100_000,
                max_index_symbols: 10_000,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    }
    rt.invalidate_workspace_meta(&ws_id);

    // 1. Seed daily_tokens and symbol_count via check_workspace_quota.
    assert!(rt.check_workspace_quota(&ws_id, now).is_ok());
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_daily_tokens(&ws_id, &bucket)
            .1,
        Some(0)
    );
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_symbol_count(&ws_id)
            .1,
        Some(0)
    );

    // 2. record_tool_usage_analytics increments the seeded daily_tokens counter directly.
    rt.record_tool_usage_analytics(&ws_id, "agent-p23", "sess-p23", 400, 800, 0, 12, now);
    let expected_delta = mcp_studio_core::policy::estimate_tokens(400)
        + mcp_studio_core::policy::estimate_tokens(800);
    let db_daily = {
        let db = mcp_studio_core::lock(&rt.db);
        mcp_studio_storage::workspaces::daily_tokens_used(db.conn(), &ws_id, &bucket).unwrap()
    };
    assert_eq!(db_daily, expected_delta);
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_daily_tokens(&ws_id, &bucket)
            .1,
        Some(expected_delta)
    );

    // 3. sync_workspace_index_nonblocking refreshes symbol_count directly from stats.total_symbols.
    let stats = rt
        .sync_workspace_index_nonblocking(&ws_id, &proj, &[], now)
        .expect("sync_workspace_index_nonblocking ok");
    assert!(stats.total_symbols >= 1);
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_symbol_count(&ws_id)
            .1,
        Some(stats.total_symbols as u64)
    );

    // 4. symbol.list triggers reindex_file and invalidates symbol_count cleanly.
    rt.call_in_workspace(
        &ws_id,
        "agent-p23",
        &json!({ "name": "symbol.list", "arguments": { "path": "src/lib.rs" } }),
    )
    .await
    .unwrap();
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_symbol_count(&ws_id)
            .1,
        None
    );

    // 5. Enqueue queue failure maps to db_error (not idempotency_conflict) and rolls back tool_calls.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch(
                "CREATE TRIGGER tr_p23_fail_ins BEFORE INSERT ON durable_queue_jobs
                 BEGIN SELECT RAISE(ABORT, 'dq insert boom'); END;",
            )
            .unwrap();
    }
    let pre_err = rt.metrics.persist_errors.load(Ordering::Relaxed);
    let pre_calls: i64 = {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .query_row("SELECT COUNT(*) FROM tool_calls", [], |r| r.get(0))
            .unwrap()
    };
    let enq_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-p23",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(enq_err.code, "db_error");
    assert_eq!(
        rt.metrics.persist_errors.load(Ordering::Relaxed),
        pre_err + 1
    );
    let post_calls: i64 = {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .query_row("SELECT COUNT(*) FROM tool_calls", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(post_calls, pre_calls);
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch("DROP TRIGGER tr_p23_fail_ins;")
            .unwrap();
    }

    // 6. Running transition queue failure rolls back tool_calls to queued and returns db_error.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch(
                "CREATE TRIGGER tr_p23_fail_run BEFORE UPDATE ON durable_queue_jobs
                 WHEN NEW.state = 'running'
                 BEGIN SELECT RAISE(ABORT, 'dq running boom'); END;",
            )
            .unwrap();
    }
    let pre_run_err = rt.metrics.persist_errors.load(Ordering::Relaxed);
    let run_err = rt
        .call_in_workspace(
            &ws_id,
            "agent-p23",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(run_err.code, "db_error");
    assert_eq!(
        rt.metrics.persist_errors.load(Ordering::Relaxed),
        pre_run_err + 1
    );
    let last_state: String = {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .query_row(
                "SELECT state FROM tool_calls ORDER BY created_at DESC, rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(last_state, "queued");
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch("DROP TRIGGER tr_p23_fail_run;")
            .unwrap();
    }

    // 7. Terminal finish queue failure keeps the tool's Ok result while bumping persist_errors once.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch(
                "CREATE TRIGGER tr_p23_fail_done BEFORE UPDATE ON durable_queue_jobs
                 WHEN NEW.state = 'completed'
                 BEGIN SELECT RAISE(ABORT, 'dq complete boom'); END;",
            )
            .unwrap();
    }
    let pre_fin_err = rt.metrics.persist_errors.load(Ordering::Relaxed);
    let ok_val = rt
        .call_in_workspace(
            &ws_id,
            "agent-p23",
            &json!({ "name": "workflow.status", "arguments": {} }),
        )
        .await
        .expect("finish persistence failure must not override completed tool result");
    assert!(ok_val.get("current_stage").is_some());
    assert_eq!(
        rt.metrics.persist_errors.load(Ordering::Relaxed),
        pre_fin_err + 1
    );
    let rolled_back_state: String = {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .query_row(
                "SELECT state FROM tool_calls ORDER BY created_at DESC, rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(rolled_back_state, "running");
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute_batch("DROP TRIGGER tr_p23_fail_done;")
            .unwrap();
    }

    // 8. record_token_usage failure increments persist_errors and invalidates daily_tokens.
    {
        let db = mcp_studio_core::lock(&rt.db);
        db.conn()
            .execute("DROP TABLE agent_token_usage", [])
            .unwrap();
    }
    let pre_dt_err = rt.metrics.persist_errors.load(Ordering::Relaxed);
    rt.record_tool_usage_analytics(&ws_id, "agent-p23", "sess-p23", 100, 100, 0, 5, now);
    assert_eq!(
        rt.metrics.persist_errors.load(Ordering::Relaxed),
        pre_dt_err + 1
    );
    assert_eq!(
        mcp_studio_core::lock(&rt.quota_counters)
            .get_daily_tokens(&ws_id, &bucket)
            .1,
        None
    );
    assert!(matches!(
        rt.check_workspace_quota(&ws_id, now).unwrap_err(),
        QuotaCheckError::Db(ref tf) if tf.code == "db_error" && tf.message.contains("daily token usage")
    ));

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn t_perf_3_1_reclaim_for_pressure_shrinks_writer_and_read_pool_without_blocking_writer() {
    use mcp_studio_core::resources::{HostMetricsSnapshot, PressureLevel, ResourceGovernor};
    use mcp_studio_storage::read_pool::{DEFAULT_READ_POOL_SIZE, DbReadPool};

    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-t-perf-3-1-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("t.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000)
        .unwrap();
    mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();

    let read_pool = Arc::new(DbReadPool::open(&db_path, DEFAULT_READ_POOL_SIZE, 4_096).unwrap());
    let gov = Arc::new(ResourceGovernor::default());
    gov.update_host_metrics(
        HostMetricsSnapshot {
            mem_total_bytes: 1_000_000_000,
            mem_available_bytes: 100_000_000,
            self_rss_bytes: 900_000_000,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(0.0),
            psi_mem_full10: Some(0.0),
            psi_cpu_some10: Some(0.0),
            cpu_cores: 4,
        },
        1_796_342_399_000,
    );
    assert_eq!(gov.level(), PressureLevel::Critical);

    let rt = ToolRuntime::new_with_governor(
        db,
        60_000,
        super::DEV_PEPPER.to_vec(),
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        Vec::new(),
        gov,
        Some(Arc::clone(&read_pool)),
    );

    // `with_reader` succeeds while the writer mutex is held.
    {
        let _writer_guard = mcp_studio_core::lock(&rt.db);
        let one = rt.with_reader(|r| r.query_int("SELECT 1;").unwrap());
        assert_eq!(one, Some(1));
    }

    // `reclaim_for_pressure` at Critical shrinks both writer (8->2 MiB) and 2 readers (4->2 MiB).
    let freed = rt.reclaim_for_pressure(0, 1_796_342_400_000);
    assert!(freed >= (6 + 4) * 1024 * 1024, "freed={freed}");
    {
        let w = mcp_studio_core::lock(&rt.db);
        assert_eq!(
            w.query_int("PRAGMA cache_size;").unwrap().unwrap(),
            -mcp_studio_core::resources::MIN_SQLITE_CACHE_KB
        );
    }
    let (shrunk, freed_after) = read_pool.shrink_memory(0);
    assert_eq!(shrunk, DEFAULT_READ_POOL_SIZE);
    assert_eq!(freed_after, 4 * 1024 * 1024);

    mcp_studio_core::remove_temp_dir(&dir);
}
