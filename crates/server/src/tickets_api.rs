//! Control Plane API for Task Board Tickets & Operator Notes (Phase 9 / D27 / T-9.7):
//! - `GET    /api/v1/workspaces/{id}/tickets?state=`
//! - `GET    /api/v1/workspaces/{id}/tickets/{ticket_id}`
//! - `POST   /api/v1/workspaces/{id}/tickets/{ticket_id}/notes` (+ SSE `ticket.note_added`)
//! - `DELETE /api/v1/workspaces/{id}/tickets/{ticket_id}` (required `reason`, syncs `.knowledges/` + `audit_log`)

use std::path::PathBuf;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::knowledges;
use mcp_studio_core::tickets::NoteCategory;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::workspaces;

#[derive(Deserialize, Default)]
pub struct TicketsQuery {
    pub state: Option<String>,
}

#[derive(Deserialize)]
pub struct AddNoteBody {
    pub category: Option<String>,
    pub note: String,
}

#[derive(Deserialize)]
pub struct DeleteTicketBody {
    pub reason: String,
}

#[derive(Deserialize)]
pub struct RenameSessionAliasBody {
    pub alias: String,
}

fn ensure_workspace(
    state: &SharedState,
    ws_id_or_slug: &str,
) -> Result<workspaces::Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let found = match workspaces::get(conn.conn(), ws_id_or_slug).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        )
    })? {
        Some(w) => Some(w),
        None => workspaces::get_by_slug(conn.conn(), ws_id_or_slug).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?,
    };
    found.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            "workspace not found",
        )
    })
}

fn parse_json_array(raw: &str) -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(raw).unwrap_or_default()
}

fn ticket_summary_json(
    t: &repo::Ticket,
    session_alias: Option<&str>,
    contract_count: usize,
    pending_notes: usize,
) -> Value {
    json!({
        "id": t.id,
        "workspace_id": t.workspace_id,
        "title": t.title,
        "description": t.description,
        "ticket_type": t.ticket_type,
        "state": t.state,
        "pending_reason": t.pending_reason,
        "owner_agent": t.owner_agent,
        "mcp_session_id": t.mcp_session_id,
        "session_alias": session_alias,
        "files": repo::parse_ticket_files(&t.files_json),
        "scope": parse_json_array(&t.scope_json),
        "knowledge_refs": parse_json_array(&t.knowledge_refs_json),
        "claim_expires_at": t.claim_expires_at,
        "expires_at": t.expires_at,
        "plan_version": t.plan_version,
        "contract_mutations": t.contract_mutations,
        "plan_frozen": t.plan_frozen,
        "plan_frozen_reason": t.plan_frozen_reason,
        "contract_count": contract_count,
        "pending_notes": pending_notes,
        "created_at": t.created_at,
        "updated_at": t.updated_at,
    })
}

fn note_json(n: &repo::TicketNote) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "author": n.author,
        "category": n.category,
        "note": n.note,
        "acked_by_agent": n.acked_by_agent,
        "acked_at": n.acked_at,
        "created_at": n.created_at,
    })
}

/// `GET /api/v1/workspaces/{id}/tickets?state=`
pub async fn tickets_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TicketsQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;
    let state_filter = q
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));

    let items: Vec<Value> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let list = repo::list_tickets(conn.conn(), &ws.id, state_filter).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id);
        let mut out = Vec::with_capacity(list.len());
        for t in &list {
            let contracts = repo::list_contracts(conn.conn(), &ws.id, &t.id).unwrap_or_default();
            let notes = repo::list_ticket_notes(conn.conn(), &ws.id, &t.id).unwrap_or_default();
            let pending = notes.iter().filter(|n| n.acked_at.is_none()).count();
            let alias = t
                .mcp_session_id
                .as_ref()
                .and_then(|s| aliases.get(s))
                .map(String::as_str);
            out.push(ticket_summary_json(t, alias, contracts.len(), pending));
        }
        out
    };

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "tickets": items, "workspace_id": ws.id } })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/tickets/{ticket_id}`
pub async fn ticket_get(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let detail = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t = repo::get_ticket(conn.conn(), &ws.id, &ticket_id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "ticket_not_found",
                    "ticket not found",
                )
            })?;
        let contracts = repo::list_contracts(conn.conn(), &ws.id, &t.id).unwrap_or_default();
        let refs = repo::refs_of(conn.conn(), &ws.id, &t.id).unwrap_or_default();
        let notes = repo::list_ticket_notes(conn.conn(), &ws.id, &t.id).unwrap_or_default();
        let pending = notes.iter().filter(|n| n.acked_at.is_none()).count();
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id);
        let session_alias = t
            .mcp_session_id
            .as_ref()
            .and_then(|s| aliases.get(s))
            .map(String::as_str);

        let mut audit_rows = Vec::new();
        if let Ok(mut stmt) = conn.conn().prepare(
            "SELECT id, actor_type, actor_id, action, metadata_json, created_at
             FROM audit_log
             WHERE workspace_id = ?1 AND target_type = 'ticket' AND target_id = ?2
             ORDER BY created_at DESC LIMIT 30",
        ) && let Ok(rows) = stmt.query_map(rusqlite::params![&ws.id, &t.id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "actor_type": r.get::<_, String>(1)?,
                "actor_id": r.get::<_, Option<String>>(2)?,
                "action": r.get::<_, String>(3)?,
                "metadata": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!({})),
                "created_at": r.get::<_, i64>(5)?,
            }))
        }) {
            for row in rows.flatten() {
                audit_rows.push(row);
            }
        }

        let mut locks = Vec::new();
        if let Ok(mut stmt) = conn.conn().prepare(
            "SELECT path, symbol FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY path, symbol",
        ) && let Ok(rows) = stmt.query_map(rusqlite::params![&ws.id, &t.id], |r| {
            Ok(json!({
                "path": r.get::<_, String>(0)?,
                "symbol": r.get::<_, String>(1)?,
            }))
        }) {
            for row in rows.flatten() {
                locks.push(row);
            }
        }

        json!({
            "ticket": ticket_summary_json(&t, session_alias, contracts.len(), pending),
            "contracts": contracts.iter().map(|c| json!({
                "symbol": c.symbol,
                "kind": c.kind,
                "signature": serde_json::from_str::<Value>(&c.signature_json).unwrap_or(json!({})),
                "version": c.version,
                "public_hash": c.public_hash,
            })).collect::<Vec<_>>(),
            "refs": refs.iter().map(|r| json!({
                "ref_ticket_id": r.ref_ticket_id,
                "symbol": r.symbol,
                "baseline_version": r.baseline_version,
                "consumer_state": r.consumer_state.as_str(),
            })).collect::<Vec<_>>(),
            "locks": locks,
            "notes": notes.iter().map(note_json).collect::<Vec<_>>(),
            "audit": audit_rows,
        })
    };

    Ok((StatusCode::OK, Json(json!({ "data": detail }))).into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/notes`
pub async fn ticket_add_note(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AddNoteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let cat_str = body.category.as_deref().unwrap_or("general").trim();
    let category = NoteCategory::parse(cat_str).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_note_category",
            "category must be one of scope_wrong, rule_wrong, early_action, or general",
        )
    })?;

    let note_text = body.note.trim();
    if note_text.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "note_empty",
            "note must not be empty",
        ));
    }

    let (saved, notice_id) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let author = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        repo::add_ticket_note(
            conn.conn(),
            &ws.id,
            &ticket_id,
            &author,
            category,
            note_text,
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };

    let payload = json!({
        "workspace_id": ws.id,
        "ticket_id": ticket_id,
        "note": note_json(&saved),
        "notice_id": notice_id,
    });
    state
        .control
        .publish_event("ticket.note_added", payload.to_string());

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": { "note": note_json(&saved), "notice_id": notice_id } })),
    )
        .into_response())
}

/// `DELETE /api/v1/workspaces/{id}/tickets/{ticket_id}`
pub async fn ticket_delete(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DeleteTicketBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delete_reason_required",
            "reason is required to delete a ticket",
        ));
    }

    let (snapshot, username) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let t = repo::get_ticket(conn.conn(), &ws.id, &ticket_id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "ticket_not_found",
                    "ticket not found",
                )
            })?;
        let uname = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        (t, uname)
    };

    let final_status = if snapshot.state == "done" {
        "done"
    } else {
        "deleted"
    };
    let actor_label = format!("User ({username})");

    let updated_files = if !ws.project_dir.trim().is_empty() {
        let project_dir = PathBuf::from(&ws.project_dir);
        knowledges::sync_ticket_delete_to_knowledges(
            &project_dir,
            &snapshot,
            &actor_label,
            final_status,
            reason,
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "knowledge_sync_failed",
                "failed to sync ticket deletion to .knowledges/",
            )
        })?
    } else {
        Vec::new()
    };

    // Discard any open virtual buffer for this ticket before deleting DB row.
    {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        // Best-effort buffer discard; ticket deletion must still proceed if no buffer was open.
        let _ = ve.discard_buffer(&ws.id, &ticket_id);
    }

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        repo::delete_ticket_with_audit(
            conn.conn(),
            &ws.id,
            &ticket_id,
            "user",
            Some(&username),
            reason,
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?;
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "deleted": true,
                "ticket_id": ticket_id,
                "final_status": final_status,
                "updated_knowledge_files": updated_files,
            }
        })),
    )
        .into_response())
}

fn session_record_json(s: &mcp_studio_storage::mcp_sessions::McpSessionRecord) -> Value {
    json!({
        "session_id": s.session_key,
        "session_source": s.session_source,
        "alias": s.alias,
        "agent_id": s.agent_id,
        "protocol_version": s.protocol_version,
        "idle_ttl_ms": s.idle_ttl_ms,
        "created_at": s.created_at,
        "last_seen": s.last_seen,
        "expires_at": s.expires_at,
        "knowledge_write_delegated": s.knowledge_write_delegated,
        "active_tickets": s.active_tickets,
    })
}

/// `GET /api/v1/workspaces/{id}/sessions` — list active agent sessions in this workspace (D29).
pub async fn workspace_sessions_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let sessions: Vec<Value> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::list_active_sessions(conn.conn(), &ws.id, now)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?
            .iter()
            .map(session_record_json)
            .collect()
    };

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "workspace_id": ws.id, "sessions": sessions } })),
    )
        .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/alias` — rename an active session alias from Dashboard (D29).
pub async fn workspace_session_rename_alias(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RenameSessionAliasBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let alias = mcp_studio_storage::mcp_sessions::normalize_alias(&body.alias).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_alias",
            "alias must be 0..=48 safe characters without control or markup characters",
        )
    })?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        mcp_studio_storage::mcp_sessions::set_alias(
            conn.conn(),
            &ws.id,
            &session_id,
            &alias,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DelegateKnowledgeWriteBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/knowledge-write` — grant or revoke
/// per-session `knowledge.write` delegation from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_knowledge_write_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateKnowledgeWriteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws.id,
            &session_id,
            body.delegated,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.logger.info(
        "session knowledge.write delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.knowledge_write_delegated {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );
    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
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
            r#"["crates/server/src/assets/app.js"]"#,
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
                    .body(Body::from(json!({ "alias": "Sinta" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rename_res.status(), StatusCode::OK);
        let rename_body = read_json(rename_res).await;
        assert_eq!(rename_body["data"]["session"]["alias"], "Sinta");

        // 1. GET /tickets lists the created ticket with session_alias = "Sinta"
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
        assert_eq!(list_body["data"]["tickets"][0]["session_alias"], "Sinta");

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
        let hist_after =
            std::fs::read_to_string(proj.join(".knowledges/ticket-history.md")).unwrap();
        assert!(hist_after.contains(&ticket.id));

        std::fs::remove_dir_all(&dir).ok();
    }
}
