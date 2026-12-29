//! Control Plane API for Task Board Tickets & Operator Notes (Phase 9 / D27 / T-9.7):
//! - `GET    /api/v1/workspaces/{id}/tickets?state=`
//! - `GET    /api/v1/workspaces/{id}/tickets/{ticket_id}`
//! - `POST   /api/v1/workspaces/{id}/tickets/{ticket_id}/notes` (+ SSE `ticket.note_added`)
//! - `DELETE /api/v1/workspaces/{id}/tickets/{ticket_id}` (required `reason`, syncs `.knowledges/` + `audit_log`)

use axum::http::StatusCode;
#[cfg(test)]
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::ApiError;
#[cfg(test)]
use crate::control::now_ms;
use crate::http::SharedState;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::workspaces;

#[cfg(test)]
mod tests;

mod diff_redact;
mod handlers;
mod parity_review;
mod plans;
mod sessions;

pub use handlers::{
    ticket_add_note, ticket_approve_request, ticket_delete, ticket_diff, ticket_extend_claim,
    ticket_get, ticket_override_verification, ticket_reject_request, ticket_release_ownership,
    ticket_review_request, ticket_set_priority, tickets_list,
};
pub use parity_review::{ParityReviewBody, ticket_parity_review};
pub use plans::{PlansQuery, RejectPlanBody, plan_approve, plan_get, plan_reject, plans_list};
pub use sessions::{
    DelegateKnowledgeWriteBody, DelegateLspExecBody, DelegateTicketCreateBody,
    workspace_session_rename_alias, workspace_session_reset_breaker,
    workspace_session_set_knowledge_write_delegate, workspace_session_set_lsp_exec_delegate,
    workspace_session_set_ticket_create_delegate, workspace_sessions_list,
};

pub(super) fn db_error_logged(
    state: &SharedState,
    context: &str,
    err: impl std::fmt::Display,
) -> ApiError {
    state
        .runtime
        .metrics
        .persist_errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state
        .control
        .logger
        .warn(context, &[crate::logging::field("error", &err.to_string())]);
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "db_error",
        "database error",
    )
}

pub(super) fn resolve_actor_username(
    state: &SharedState,
    conn: &rusqlite::Connection,
    user_id: i64,
) -> Result<String, ApiError> {
    let user = mcp_studio_storage::accounts::get_user(conn)
        .map_err(|e| db_error_logged(state, "failed to resolve operator username", e))?;
    Ok(user
        .map(|u| u.username)
        .unwrap_or_else(|| format!("user:{user_id}")))
}

#[derive(Deserialize, Default)]
pub struct TicketsQuery {
    pub state: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct TicketDiffQuery {
    pub path: Option<String>,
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
#[serde(deny_unknown_fields)]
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

#[derive(Deserialize, Default)]
pub struct ReviewRequestBody {
    #[serde(default)]
    pub resume: bool,
}

#[derive(Deserialize, Default)]
pub struct ExtendClaimBody {
    pub extend_ms: Option<i64>,
}

#[derive(Deserialize, Default)]
pub struct SetPriorityBody {
    pub priority_session_id: Option<String>,
}

fn default_true_override() -> bool {
    true
}

#[derive(Deserialize)]
pub struct OverrideVerificationBody {
    pub reason: String,
    #[serde(default = "default_true_override")]
    pub mark_done: bool,
}

pub(super) fn verification_gate_json(
    g: &mcp_studio_storage::commands::TicketVerificationGateStatus,
) -> Value {
    json!({
        "command_id": g.command_id,
        "alias": g.alias,
        "command": g.command,
        "mode": g.mode,
        "status": g.status,
        "verified_ok": g.verified_ok,
        "stale": g.stale,
        "exit_code": g.exit_code,
        "output_sha256": if g.output_sha256.is_empty() { None } else { Some(g.output_sha256.as_str()) },
        "ran_at": g.ran_at,
        "tree_state_stamp": if g.tree_state_stamp.is_empty() { None } else { Some(g.tree_state_stamp.as_str()) },
        "current_tree_stamp": g.current_tree_stamp,
    })
}

pub(super) fn ensure_workspace(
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

pub(super) fn parse_json_array(raw: &str) -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(raw).unwrap_or_default()
}

pub(super) fn ticket_srp_split_json(t: &repo::Ticket) -> Value {
    let files = repo::parse_ticket_files(&t.files_json);
    let is_srp_split =
        t.ticket_type.as_deref() == Some("refactor") && t.blocked_ticket_id.is_some();
    let created_files: Vec<String> = files
        .iter()
        .filter(|f| f.op == mcp_studio_core::tickets::FileOp::Create)
        .map(|f| f.path.clone())
        .collect();
    json!({
        "is_srp_split": is_srp_split,
        "blocks_ticket_id": if is_srp_split { t.blocked_ticket_id.as_deref() } else { None },
        "created_files": created_files,
    })
}

pub(super) fn list_ticket_srp_waivers_json(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    ticket_id: &str,
) -> Result<Vec<Value>, ApiError> {
    let rows = repo::list_ticket_srp_waivers(conn, workspace_id, ticket_id).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        )
    })?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let meta = match serde_json::from_str::<Value>(&row.metadata_json) {
                Ok(v) => v,
                Err(_) => json!({}),
            };
            json!({
                "id": row.id,
                "actor_id": row.actor_id,
                "rule": meta.get("rule").and_then(|v| v.as_str()).unwrap_or(""),
                "target_symbol": meta.get("target_symbol").and_then(|v| v.as_str()).unwrap_or(""),
                "reason": meta.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
                "path": meta.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                "mode": meta.get("mode").and_then(|v| v.as_str()).unwrap_or("balanced"),
                "lead_approved": meta.get("lead_approved").and_then(|v| v.as_bool()).unwrap_or(false),
                "created_at": row.created_at,
            })
        })
        .collect())
}

pub(super) fn ticket_summary_json(
    t: &repo::Ticket,
    session_alias: Option<&str>,
    created_by_alias: Option<&str>,
    contract_count: usize,
    pending_notes: usize,
) -> Value {
    let mut v = json!({
        "id": t.id,
        "workspace_id": t.workspace_id,
        "plan_id": t.plan_id,
        "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
        "title": t.title,
        "description": t.description,
        "ticket_type": t.ticket_type,
        "state": t.state,
        "pending_reason": t.pending_reason,
        "parity_review_pending": mcp_studio_core::tickets::is_pending_parity_review(&t.state, &t.pending_reason),
        "owner_agent": t.owner_agent,
        "mcp_session_id": t.mcp_session_id,
        "session_alias": session_alias,
        "created_by_session_id": t.created_by_session_id,
        "created_by_alias": created_by_alias,
        "request_urgency": t.request_urgency,
        "request_reason": t.request_reason,
        "request_evidence": t.request_evidence,
        "blocked_ticket_id": t.blocked_ticket_id,
        "srp_split": ticket_srp_split_json(t),
        "emergency_at": t.emergency_at,
        "escalation_paused_remaining_ms": t.escalation_paused_remaining_ms,
        "files": repo::parse_ticket_files(&t.files_json),
        "scope": mcp_studio_core::tickets::scope_paths_from_manifest(&repo::parse_ticket_files(&t.files_json)),
        "knowledge_refs": parse_json_array(&t.knowledge_refs_json),
        "claim_expires_at": t.claim_expires_at,
        "claim_hold_at": t.claim_hold_at,
        "claim_extended_count": t.claim_extended_count,
        "priority_session_id": t.priority_session_id,
        "expires_at": t.expires_at,
        "plan_version": t.plan_version,
        "contract_mutations": t.contract_mutations,
        "plan_frozen": t.plan_frozen,
        "plan_frozen_reason": t.plan_frozen_reason,
        "contract_count": contract_count,
        "pending_notes": pending_notes,
        "created_at": t.created_at,
        "updated_at": t.updated_at,
    });
    if let Some(obj) = v.as_object_mut() {
        obj.insert("effort_estimate".to_string(), json!(t.effort_estimate));
        obj.insert("min_context".to_string(), json!(t.min_context));
        obj.insert("min_reasoning".to_string(), json!(t.min_reasoning));
        obj.insert("provider_policy".to_string(), json!(t.provider_policy));
        obj.insert(
            "expertise_refs".to_string(),
            json!(parse_json_array(&t.expertise_refs_json)),
        );
        obj.insert(
            "env_requirements".to_string(),
            json!(parse_json_array(&t.env_requirements_json)),
        );
        obj.insert("completion_proof".to_string(), json!(t.completion_proof));
        obj.insert("min_track_record".to_string(), json!(t.min_track_record));
        obj.insert(
            "selected_model_key".to_string(),
            json!(t.selected_model_key),
        );
        obj.insert("require_probe".to_string(), json!(t.require_probe));
        obj.insert("probe_id".to_string(), json!(t.probe_id));
        obj.insert("claimed_at".to_string(), json!(t.claimed_at));
        obj.insert("completed_at".to_string(), json!(t.completed_at));
        obj.insert(
            "actual_duration_ms".to_string(),
            json!(t.actual_duration_ms),
        );
    }
    v
}

pub(super) fn note_json(n: &repo::TicketNote) -> Value {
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
