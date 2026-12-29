//! Workspace plan listing, detail, approval, and rejection endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;

use super::{
    db_error_logged, ensure_workspace, parse_json_array, resolve_actor_username,
    ticket_summary_json,
};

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
    state: &SharedState,
    p: &mcp_studio_storage::plans::Plan,
    prog: &mcp_studio_storage::plans::PlanProgress,
) -> Result<Value, ApiError> {
    let milestones = mcp_studio_storage::plans::parse_milestones(&p.milestones_json)
        .map_err(|e| db_error_logged(state, "corrupt plan milestones_json", e))?;
    let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json)
        .map_err(|e| db_error_logged(state, "corrupt plan draft_tickets_json", e))?;
    Ok(json!({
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
    }))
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
        let progress_map =
            mcp_studio_storage::plans::plan_progress_by_workspace(conn.conn(), &ws.id).map_err(
                |_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    )
                },
            )?;
        let mut out = Vec::with_capacity(list.len());
        for p in &list {
            let prog = progress_map.get(&p.id).cloned().unwrap_or_default();
            out.push(plan_summary_json(&state, p, &prog)?);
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
        let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json)
            .map_err(|e| db_error_logged(&state, "corrupt plan draft_tickets_json", e))?;
        let tickets = mcp_studio_storage::plans::list_plan_tickets(conn.conn(), &ws.id, &p.id)
            .unwrap_or_default();
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id)
            .map_err(|e| db_error_logged(&state, "failed to load session aliases", e))?;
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
            "plan": plan_summary_json(&state, &p, &prog)?,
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        Json(json!({ "data": { "plan": plan_summary_json(&state, &updated, &prog)? } })),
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        Json(json!({ "data": { "plan": plan_summary_json(&state, &updated, &prog)? } })),
    )
        .into_response())
}
