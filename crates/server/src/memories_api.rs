//! Control Plane API for project & global Markdown memories (`FR-10`, F20: T-20.2).
//!
//! Endpoints:
//! - `GET /api/v1/workspaces/{id}/memories`
//! - `POST /api/v1/workspaces/{id}/memories`
//! - `GET /api/v1/workspaces/{id}/memories/{name}`
//! - `PUT /api/v1/workspaces/{id}/memories/{name}`
//! - `DELETE /api/v1/workspaces/{id}/memories/{name}`
//! - `POST /api/v1/workspaces/{id}/memories/{name}/rename`

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::memories::{self, MemoryError, ProjectMemory};
use mcp_studio_storage::workspaces;

fn map_mem_err(e: MemoryError) -> ApiError {
    match e {
        MemoryError::InvalidName => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_memory_name",
            "memory name is invalid",
        ),
        MemoryError::InvalidScope => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_memory_scope",
            "memory scope must be 'project' or 'global'",
        ),
        MemoryError::ReadOnly => ApiError::new(
            StatusCode::FORBIDDEN,
            "memory_read_only",
            "memory is marked read_only",
        ),
        MemoryError::Duplicate => ApiError::new(
            StatusCode::CONFLICT,
            "memory_exists",
            "memory with that name already exists",
        ),
        MemoryError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "memory not found")
        }
        MemoryError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        ),
    }
}

fn memory_json(m: &ProjectMemory) -> Value {
    json!({
        "id": m.id,
        "workspace_id": m.workspace_id,
        "scope": m.scope,
        "name": m.name,
        "ref": m.mem_ref(),
        "content": m.content,
        "read_only": m.read_only,
        "ignored": m.ignored,
        "created_at": m.created_at,
        "updated_at": m.updated_at,
    })
}

fn ensure_ws(conn: &rusqlite::Connection, id: &str) -> Result<String, ApiError> {
    let ws = workspaces::get(conn, id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;
    Ok(ws.id)
}

#[derive(Deserialize, Default)]
pub struct ListMemoriesQuery {
    pub scope: Option<String>,
    pub topic: Option<String>,
    #[serde(default)]
    pub include_ignored: bool,
}

#[derive(Deserialize, Default)]
pub struct MemoryScopeQuery {
    pub scope: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateMemoryBody {
    pub name: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub ignored: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateMemoryBody {
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub ignored: Option<bool>,
}

#[derive(Deserialize)]
pub struct RenameMemoryBody {
    pub new_name: String,
    #[serde(default)]
    pub old_scope: Option<String>,
    #[serde(default)]
    pub new_scope: Option<String>,
}

/// `GET /api/v1/workspaces/{id}/memories`
pub async fn memories_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(q): Query<ListMemoriesQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let (items, onboarding) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;
        let list = memories::list(
            conn.conn(),
            &ws_id,
            q.scope.as_deref(),
            q.topic.as_deref(),
            q.include_ignored,
        )
        .map_err(map_mem_err)?;
        let ob = memories::get_onboarding(conn.conn(), &ws_id).map_err(map_mem_err)?;
        (list, ob)
    };

    let data: Vec<Value> = items.iter().map(memory_json).collect();
    Ok(Json(json!({
        "data": {
            "memories": data,
            "onboarding": onboarding.map(|o| json!({
                "completed_at": o.completed_at,
                "summary": serde_json::from_str::<Value>(&o.summary_json).unwrap_or_else(|_| json!({})),
            })),
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/memories`
pub async fn memories_create(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateMemoryBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (scope, name) = memories::normalize_scope_and_name(body.scope.as_deref(), &body.name)
        .map_err(map_mem_err)?;

    let saved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;
        let mut m = memories::write(
            conn.conn(),
            &ws_id,
            &scope,
            &name,
            &body.content,
            false,
            now,
        )
        .map_err(map_mem_err)?;
        if body.read_only.is_some() || body.ignored.is_some() {
            m = memories::set_flags(
                conn.conn(),
                &ws_id,
                &scope,
                &name,
                body.read_only,
                body.ignored,
                now,
            )
            .map_err(map_mem_err)?;
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "memory.write",
            Some("workspace"),
            Some(&ws_id),
            now,
        );
        m
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": memory_json(&saved) })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/memories/{name}`
pub async fn memories_get(
    State(state): State<SharedState>,
    Path((id, raw_name)): Path<(String, String)>,
    Query(q): Query<MemoryScopeQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let (scope, name) =
        memories::normalize_scope_and_name(q.scope.as_deref(), &raw_name).map_err(map_mem_err)?;
    let found = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;
        memories::read(conn.conn(), &ws_id, &scope, &name)
            .map_err(map_mem_err)?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "memory not found"))?
    };

    Ok(Json(json!({ "data": memory_json(&found) })).into_response())
}

/// `PUT /api/v1/workspaces/{id}/memories/{name}`
pub async fn memories_put(
    State(state): State<SharedState>,
    Path((id, raw_name)): Path<(String, String)>,
    Query(q): Query<MemoryScopeQuery>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<UpdateMemoryBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let scope_hint = body.scope.as_deref().or(q.scope.as_deref());
    let (scope, name) =
        memories::normalize_scope_and_name(scope_hint, &raw_name).map_err(map_mem_err)?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;

        // Operator may toggle `read_only` / `ignored` flags explicitly; if `read_only` is being
        // disabled in this request, apply flags first so content update is allowed.
        if body.read_only == Some(false) {
            memories::set_flags(
                conn.conn(),
                &ws_id,
                &scope,
                &name,
                Some(false),
                body.ignored,
                now,
            )
            .map_err(map_mem_err)?;
        }

        let mut mem = if let Some(ref content) = body.content {
            memories::write(conn.conn(), &ws_id, &scope, &name, content, false, now)
                .map_err(map_mem_err)?
        } else {
            memories::read(conn.conn(), &ws_id, &scope, &name)
                .map_err(map_mem_err)?
                .ok_or_else(|| {
                    ApiError::new(StatusCode::NOT_FOUND, "not_found", "memory not found")
                })?
        };

        if (body.read_only.is_some() && body.read_only != Some(false)) || body.ignored.is_some() {
            mem = memories::set_flags(
                conn.conn(),
                &ws_id,
                &scope,
                &name,
                body.read_only,
                body.ignored,
                now,
            )
            .map_err(map_mem_err)?;
        }

        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "memory.update",
            Some("workspace"),
            Some(&ws_id),
            now,
        );
        mem
    };

    Ok(Json(json!({ "data": memory_json(&updated) })).into_response())
}

/// `DELETE /api/v1/workspaces/{id}/memories/{name}`
pub async fn memories_delete(
    State(state): State<SharedState>,
    Path((id, raw_name)): Path<(String, String)>,
    Query(q): Query<MemoryScopeQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (scope, name) =
        memories::normalize_scope_and_name(q.scope.as_deref(), &raw_name).map_err(map_mem_err)?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;
        let deleted =
            memories::delete(conn.conn(), &ws_id, &scope, &name, false).map_err(map_mem_err)?;
        if !deleted {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "memory not found",
            ));
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "memory.delete",
            Some("workspace"),
            Some(&ws_id),
            now,
        );
    }

    Ok(Json(json!({ "data": { "deleted": true, "scope": scope, "name": name } })).into_response())
}

/// `POST /api/v1/workspaces/{id}/memories/{name}/rename`
pub async fn memories_rename(
    State(state): State<SharedState>,
    Path((id, raw_old)): Path<(String, String)>,
    Query(q): Query<MemoryScopeQuery>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RenameMemoryBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let old_scope_hint = body.old_scope.as_deref().or(q.scope.as_deref());
    let new_scope_hint = body.new_scope.as_deref().or(old_scope_hint);
    let (old_scope, old_name) =
        memories::normalize_scope_and_name(old_scope_hint, &raw_old).map_err(map_mem_err)?;
    let (new_scope, new_name) =
        memories::normalize_scope_and_name(new_scope_hint, &body.new_name).map_err(map_mem_err)?;

    let report = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws_id = ensure_ws(conn.conn(), &id)?;
        let rep = memories::rename(
            conn.conn(),
            &ws_id,
            &old_scope,
            &old_name,
            &new_scope,
            &new_name,
            now,
        )
        .map_err(map_mem_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "memory.rename",
            Some("workspace"),
            Some(&ws_id),
            now,
        );
        rep
    };

    Ok(Json(json!({
        "data": {
            "memory": memory_json(&report.memory),
            "updated_references": report.updated_references,
            "skipped_read_only": report.skipped_read_only,
        }
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, control, http, logging::Logger, tools::ToolRuntime};
    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    const CP_HOST: &str = "127.0.0.1:8787";

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    #[tokio::test]
    async fn f20_t2_project_memory_control_api_and_mcp_tools_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f20-mem-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mem.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("bak"), 1).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();

        let rt = ToolRuntime::new(db, 30_000);
        rt.start_queue();
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(
            &cfg,
            &dir.to_string_lossy(),
            rt.clone(),
            Some("tok-m"),
            logger,
        );

        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(conn.conn(), "admin", "Admin", &h, 10)
                .unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                conn.conn(),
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
        let ws = "ws-dev-0001";

        // 1. Create project memory + global memory + read_only memory via Control Plane API
        let c1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws}/memories"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "auth",
                            "content": "# Auth
                        Token flow."
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(c1.status(), StatusCode::CREATED);

        let c2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws}/memories"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "overview",
                            "content": "Refer to `mem:auth` and `mem:global/conventions`."
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(c2.status(), StatusCode::CREATED);

        let c3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws}/memories"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "conventions",
                            "scope": "global",
                            "content": "Global coding style; see `mem:auth`.",
                            "read_only": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(c3.status(), StatusCode::CREATED);

        // 2. Rename `auth` -> `security` via API -> updates `overview` but skips read_only `conventions`
        let ren = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws}/memories/auth/rename"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "new_name": "security" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ren.status(), StatusCode::OK);
        let ren_j = read_json(ren).await;
        assert_eq!(ren_j["data"]["updated_references"], 1);
        assert_eq!(ren_j["data"]["skipped_read_only"], 1);

        let ov = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws}/memories/overview"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ov.status(), StatusCode::OK);
        assert!(
            read_json(ov).await["data"]["content"]
                .as_str()
                .unwrap()
                .contains("`mem:security`")
        );

        // 3. Attempting to delete read_only `conventions` is rejected with 403 memory_read_only
        let del_ro = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/workspaces/{ws}/memories/conventions?scope=global"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_ro.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_json(del_ro).await["error"]["code"], "memory_read_only");

        // 4. MCP tool test: memory.write rejected without delegation, succeeds with delegation,
        //    and memory.onboarding is idempotent once per workspace.
        let sid = "11111111-1111-4111-8111-111111111111";
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                ws,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-mem"),
                "2025-03-26",
                3_600_000,
                now_ms(),
            )
            .unwrap();
        }
        let denied = rt
            .call_in_workspace_with_session(
                ws,
                "agent-mem",
                Some(sid),
                &json!({
                    "name": "memory.write",
                    "arguments": { "name": "notes", "content": "hello" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied.code, "knowledge_write_not_delegated");

        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                ws,
                sid,
                true,
                "user",
                Some("1"),
                now_ms(),
            )
            .unwrap();
        }

        let ob1 = rt
            .call_in_workspace_with_session(
                ws,
                "agent-mem",
                Some(sid),
                &json!({
                    "name": "memory.onboarding",
                    "arguments": { "summary": "Run cargo test --workspace" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(ob1["already_completed"], false);

        let ob2 = rt
            .call_in_workspace_with_session(
                ws,
                "agent-mem",
                Some(sid),
                &json!({
                    "name": "memory.onboarding",
                    "arguments": { "summary": "Should not overwrite" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(ob2["already_completed"], true);

        let listed = rt
            .call_in_workspace_with_session(
                ws,
                "agent-mem",
                Some(sid),
                &json!({
                    "name": "memory.list",
                    "arguments": {}
                }),
            )
            .await
            .unwrap();
        assert_eq!(listed["onboarding_completed"], true);
        assert!(listed["count"].as_u64().unwrap() >= 4);

        std::fs::remove_dir_all(&dir).ok();
    }
}
