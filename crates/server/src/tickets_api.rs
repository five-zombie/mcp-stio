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

#[derive(Deserialize, Default)]
pub struct ApproveRequestBody {
    #[serde(default)]
    pub open_to_others: bool,
    pub files: Option<Value>,
    pub knowledge_refs: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct RejectRequestBody {
    pub reason: String,
}

#[derive(Deserialize, Default)]
pub struct ReleaseOwnershipBody {
    #[serde(default)]
    pub reason: String,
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
    created_by_alias: Option<&str>,
    contract_count: usize,
    pending_notes: usize,
) -> Value {
    json!({
        "id": t.id,
        "workspace_id": t.workspace_id,
        "plan_id": t.plan_id,
        "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
        "title": t.title,
        "description": t.description,
        "ticket_type": t.ticket_type,
        "state": t.state,
        "pending_reason": t.pending_reason,
        "owner_agent": t.owner_agent,
        "mcp_session_id": t.mcp_session_id,
        "session_alias": session_alias,
        "created_by_session_id": t.created_by_session_id,
        "created_by_alias": created_by_alias,
        "request_urgency": t.request_urgency,
        "request_reason": t.request_reason,
        "request_evidence": t.request_evidence,
        "blocked_ticket_id": t.blocked_ticket_id,
        "emergency_at": t.emergency_at,
        "files": repo::parse_ticket_files(&t.files_json),
        "scope": mcp_studio_core::tickets::scope_paths_from_manifest(&repo::parse_ticket_files(&t.files_json)),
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
            let creator_alias = t
                .created_by_session_id
                .as_ref()
                .and_then(|s| aliases.get(s))
                .map(String::as_str);
            out.push(ticket_summary_json(
                t,
                alias,
                creator_alias,
                contracts.len(),
                pending,
            ));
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
        let created_by_alias = t
            .created_by_session_id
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
            "ticket": ticket_summary_json(&t, session_alias, created_by_alias, contracts.len(), pending),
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
        knowledges::sync_ticket_delete_to_knowledges_in(
            &project_dir,
            &ws.knowledge_dir,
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
                "failed to sync ticket deletion to workspace knowledge directory",
            )
        })?
    } else {
        Vec::new()
    };

    // Discard any open virtual buffer for this ticket before deleting DB row.
    {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        // Best-effort buffer discard; ticket deletion must still proceed if no buffer was open.
        if let Err(e) = ve.discard_buffer(&ws.id, &ticket_id) {
            state.control.logger.warn(
                "failed to discard virtual buffer on ticket delete",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("ticket_id", &ticket_id),
                    crate::logging::field("error", &e),
                ],
            );
        }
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

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/approve-request` (D40)
pub async fn ticket_approve_request(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ApproveRequestBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let proj_dir = ws.project_dir.trim();
    let proj_path = (!proj_dir.is_empty()).then(|| std::path::Path::new(proj_dir));
    let updated_files_json = if let Some(fv) = body.files.as_ref().filter(|v| !v.is_null()) {
        let (_, targets) =
            mcp_studio_core::tickets::parse_and_normalize_manifest(Some("bugfix"), Some(fv), None)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_files",
                        "invalid files manifest",
                    )
                })?;
        let ignored_paths: Vec<String> =
            serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
        crate::tools::validate_bugfix_manifest_targets(
            proj_path,
            &ws.knowledge_dir,
            &targets,
            &ignored_paths,
            &ws.symbol_source,
            false,
            &state.runtime.trusted_dir_projects,
            "approve_request",
        )
        .map_err(|f| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                if f.code == "symbol_not_found" {
                    "symbol_not_found"
                } else {
                    "invalid_files"
                },
                "invalid bugfix files manifest target",
            )
        })?;
        Some(serde_json::to_string(&targets).unwrap_or_else(|_| "[]".to_string()))
    } else {
        None
    };
    let updated_refs_json = if let Some(refs) = body.knowledge_refs.as_ref() {
        let cleaned: Vec<String> = refs
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_knowledge_ref",
                "knowledge_refs must contain at least one workspace knowledge path when provided",
            ));
        }
        let normalized =
            crate::tools::normalize_ticket_knowledge_refs(proj_path, &ws.knowledge_dir, &cleaned)
                .map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_knowledge_ref",
                    "invalid knowledge_refs path",
                )
            })?;
        Some(serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".to_string()))
    } else {
        None
    };

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        repo::approve_ticket_request(
            conn.conn(),
            &ws.id,
            &ticket_id,
            body.open_to_others,
            updated_files_json.as_deref(),
            updated_refs_json.as_deref(),
            "user",
            Some(&username),
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::InvalidTransition { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "ticket is not in 'requested' state",
            ),
            repo::TicketError::DuplicateActiveBugfix { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "duplicate_active_bugfix",
                "revised files overlap an existing active bugfix ticket",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };

    state.control.publish_event(
        "ticket.updated",
        json!({
            "workspace_id": ws.id,
            "ticket_id": ticket.id,
            "state": ticket.state,
            "action": "approve_request",
            "open_to_others": body.open_to_others,
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "open_to_others": body.open_to_others,
                "created_by_session_id": ticket.created_by_session_id,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/reject-request` (D40)
pub async fn ticket_reject_request(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RejectRequestBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reject_reason_required",
            "reason is required to reject a ticket request",
        ));
    }

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        repo::reject_ticket_request(
            conn.conn(),
            &ws.id,
            &ticket_id,
            reason,
            "user",
            Some(&username),
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::InvalidTransition { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "ticket is not in 'requested' state",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };

    state.control.publish_event(
        "ticket.updated",
        json!({
            "workspace_id": ws.id,
            "ticket_id": ticket.id,
            "state": ticket.state,
            "action": "reject_request",
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "reason": reason,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/release-ownership` (D40)
pub async fn ticket_release_ownership(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReleaseOwnershipBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        repo::release_ticket_ownership(
            conn.conn(),
            &ws.id,
            &ticket_id,
            body.reason.trim(),
            "user",
            Some(&username),
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::InvalidTransition { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "cannot release ownership on a completed or cancelled ticket",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };

    state.control.publish_event(
        "ticket.updated",
        json!({
            "workspace_id": ws.id,
            "ticket_id": ticket.id,
            "state": ticket.state,
            "action": "release_ownership",
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "created_by_session_id": ticket.created_by_session_id,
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
        "ticket_create_delegated": s.ticket_create_delegated,
        "lsp_exec_delegated": s.lsp_exec_delegated,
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
pub struct DelegateLspExecBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/lsp-exec` — grant or revoke
/// per-session LSP execution delegation from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_lsp_exec_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateLspExecBody>,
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
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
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
        "session lsp_exec delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.lsp_exec_delegated {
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

#[derive(Deserialize)]
pub struct DelegateTicketCreateBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/ticket-create` — grant or revoke
/// per-session ticket lifecycle delegation (`ticket.create`, `ticket.delete`, `ticket.freeze`,
/// `plan.create`, `plan.update`, `plan.promote`) from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_ticket_create_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateTicketCreateBody>,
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
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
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
        "session ticket.create delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.ticket_create_delegated {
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

// ---------------------------------------------------------------- Plans & Milestones API (D32 / T-12.6)

#[derive(Deserialize, Default)]
pub struct PlansQuery {
    pub status: Option<String>,
    pub kind: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct RejectPlanBody {
    pub reason: Option<String>,
}

fn plan_summary_json(
    p: &mcp_studio_storage::plans::Plan,
    prog: &mcp_studio_storage::plans::PlanProgress,
) -> Value {
    let milestones = mcp_studio_storage::plans::parse_milestones(&p.milestones_json);
    let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json);
    json!({
        "id": p.id,
        "workspace_id": p.workspace_id,
        "title": p.title,
        "goal": p.goal,
        "kind": p.kind,
        "status": p.status,
        "knowledge_refs": parse_json_array(&p.knowledge_refs_json),
        "milestones": milestones,
        "draft_ticket_count": drafts.len(),
        "approved": p.approved_at.is_some(),
        "approved_by": p.approved_by,
        "approved_at": p.approved_at,
        "created_by_agent": p.created_by_agent,
        "progress": {
            "total": prog.total_tickets,
            "done": prog.done_tickets,
            "active": prog.active_tickets,
            "open": prog.open_tickets,
        },
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    })
}

/// `GET /api/v1/workspaces/{id}/plans?status=&kind=`
pub async fn plans_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PlansQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;
    let status_filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
    let kind_filter = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));

    let items: Vec<Value> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let list =
            mcp_studio_storage::plans::list_plans(conn.conn(), &ws.id, status_filter, kind_filter)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    )
                })?;
        let mut out = Vec::with_capacity(list.len());
        for p in &list {
            let prog = mcp_studio_storage::plans::plan_progress(conn.conn(), &ws.id, &p.id)
                .unwrap_or_default();
            out.push(plan_summary_json(p, &prog));
        }
        out
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws.id,
                "require_plan_approval": ws.require_plan_approval,
                "plans": items,
            }
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/plans/{plan_id}`
pub async fn plan_get(
    State(state): State<SharedState>,
    Path((id, plan_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let detail = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let p = mcp_studio_storage::plans::get_plan(conn.conn(), &ws.id, &plan_id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "plan_not_found", "plan not found")
            })?;
        let prog = mcp_studio_storage::plans::plan_progress(conn.conn(), &ws.id, &p.id)
            .unwrap_or_default();
        let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json);
        let tickets = mcp_studio_storage::plans::list_plan_tickets(conn.conn(), &ws.id, &p.id)
            .unwrap_or_default();
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id);
        let ticket_items: Vec<Value> = tickets
            .iter()
            .map(|t| {
                let alias = t
                    .mcp_session_id
                    .as_ref()
                    .and_then(|s| aliases.get(s))
                    .map(String::as_str);
                ticket_summary_json(t, alias, None, 0, 0)
            })
            .collect();
        json!({
            "plan": plan_summary_json(&p, &prog),
            "draft_tickets": drafts,
            "tickets": ticket_items,
        })
    };

    Ok((StatusCode::OK, Json(json!({ "data": detail }))).into_response())
}

/// `POST /api/v1/workspaces/{id}/plans/{plan_id}/approve`
pub async fn plan_approve(
    State(state): State<SharedState>,
    Path((id, plan_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let (updated, prog) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        let p =
            mcp_studio_storage::plans::approve_plan(conn.conn(), &ws.id, &plan_id, &username, now)
                .map_err(|e| match e {
                    mcp_studio_storage::plans::PlanError::NotFound => {
                        ApiError::new(StatusCode::NOT_FOUND, "plan_not_found", "plan not found")
                    }
                    mcp_studio_storage::plans::PlanError::AlreadyPromoted => ApiError::new(
                        StatusCode::CONFLICT,
                        "plan_already_promoted",
                        "plan has already been promoted",
                    ),
                    _ => ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    ),
                })?;
        let prog = mcp_studio_storage::plans::plan_progress(conn.conn(), &ws.id, &p.id)
            .unwrap_or_default();
        (p, prog)
    };

    state.control.publish_event(
        "plan.updated",
        json!({ "workspace_id": ws.id, "plan_id": updated.id, "status": updated.status })
            .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "plan": plan_summary_json(&updated, &prog) } })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/plans/{plan_id}/reject`
pub async fn plan_reject(
    State(state): State<SharedState>,
    Path((id, plan_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RejectPlanBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("returned to draft by operator");

    let (updated, prog) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
        let p = mcp_studio_storage::plans::reject_plan(
            conn.conn(),
            &ws.id,
            &plan_id,
            &username,
            reason,
            now,
        )
        .map_err(|e| match e {
            mcp_studio_storage::plans::PlanError::NotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "plan_not_found", "plan not found")
            }
            mcp_studio_storage::plans::PlanError::AlreadyPromoted => ApiError::new(
                StatusCode::CONFLICT,
                "plan_already_promoted",
                "plan has already been promoted",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?;
        let prog = mcp_studio_storage::plans::plan_progress(conn.conn(), &ws.id, &p.id)
            .unwrap_or_default();
        (p, prog)
    };

    state.control.publish_event(
        "plan.updated",
        json!({ "workspace_id": ws.id, "plan_id": updated.id, "status": updated.status })
            .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "plan": plan_summary_json(&updated, &prog) } })),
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
            "Sinta",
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
        assert_eq!(detail["data"]["ticket"]["created_by_alias"], "Sinta");
        assert_eq!(detail["data"]["ticket"]["request_urgency"], "emergency");
        assert_eq!(detail["data"]["ticket"]["request_reason"], "null ptr check");
        assert_eq!(
            detail["data"]["ticket"]["request_evidence"],
            "panic at line 12"
        );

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
}
