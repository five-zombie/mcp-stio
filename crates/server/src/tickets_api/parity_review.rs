//! Control Plane API handler & serializer for human commit parity review (`F44` / `T-44.5`):
//! `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/parity-review`

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_core::tickets::is_pending_parity_review;
use mcp_studio_storage::tickets as repo;

use super::{ensure_workspace, resolve_actor_username};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParityReviewBody {
    pub decision: String,
    #[serde(default)]
    pub note: String,
}

pub(super) fn build_parity_review_json(
    snapshot: Option<repo::ParityReviewSnapshot>,
    current_bundle_sha256: Option<String>,
    is_pending: bool,
) -> Value {
    let Some(snap) = snapshot else {
        return Value::Null;
    };
    let req_sha = snap.request.bundle_sha256.clone();
    let bundle_matches = current_bundle_sha256
        .as_deref()
        .is_some_and(|cur| !cur.is_empty() && cur == req_sha);
    json!({
        "pending": is_pending,
        "status": snap.decision.status,
        "audit_id": snap.request.audit_id,
        "bundle_sha256": req_sha,
        "current_bundle_sha256": current_bundle_sha256,
        "bundle_matches": bundle_matches,
        "comment": snap.request.comment,
        "missing": snap.request.missing,
        "split_map": snap.request.split_map,
        "parity_explanations": snap.request.parity_explanations,
        "escalation_reasons": snap.request.escalation_reasons,
        "reduction_pct": snap.request.reduction_pct,
        "requested_at": snap.request.created_at,
        "reviewed_by": snap.decision.reviewed_by,
        "review_note": snap.decision.review_note,
        "reviewed_at": snap.decision.reviewed_at,
    })
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/parity-review` (`F44` / `T-44.5`)
///
/// CSRF-protected operator review endpoint for tickets frozen in `pending` awaiting human
/// commit parity review (`decision: "approve" | "reject"`):
/// - `approve`: verifies live virtual buffer `bundle_sha256` still matches 100% (rejects with
///   `409 bundle_hash_mismatch` if buffer changed even 1 byte), records `commit_parity.human_approved`,
///   thaws `pending -> claimed` + unfreezes buffers, and binds a single-use approval token.
/// - `reject`: records `commit_parity.human_rejected`, thaws `pending -> claimed` + unfreezes
///   buffers, and queues an unacked operator note + piggyback notice for the AI worker.
pub async fn ticket_parity_review(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ParityReviewBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let decision = body.decision.trim().to_ascii_lowercase();
    if !matches!(decision.as_str(), "approve" | "reject") {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_decision",
            "decision must be 'approve' or 'reject'",
        ));
    }
    let note = body.note.trim();
    if decision == "reject" && note.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reject_note_required",
            "note is required when rejecting a commit parity review",
        ));
    }

    // Phase 1 (under `self.db` lock): verify ticket exists in workspace, is frozen for parity
    // review, and load the latest escalated `commit_parity.review_requested` record.
    let (ticket, manifest, review_req, username) = {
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
        if !is_pending_parity_review(&t.state, &t.pending_reason) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "ticket is not pending human commit parity review",
            ));
        }
        let req = repo::latest_parity_review_request(conn.conn(), &ws.id, &t.id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "review_request_missing",
                    "no commit parity review request found for this ticket",
                )
            })?;
        let manifest = repo::parse_ticket_files(&t.files_json);
        let uname = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        (t, manifest, req, uname)
    };

    if decision == "approve" {
        // Phase 2a (outside `self.db` lock): compute live stitched `bundle_sha256` and require
        // an exact 100% match against the reviewed bundle hash.
        let current_sha = {
            let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
            ve.compute_ticket_bundle_sha256(&ws.id, &ticket.id, &manifest)
                .map_err(|e| {
                    ApiError::owned(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "buffer_hash_failed",
                        format!("failed to compute current virtual buffer bundle hash: {e}"),
                    )
                })?
        };
        let Some(live_sha) = current_sha else {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "bundle_hash_mismatch",
                "staged virtual buffers are no longer present for this ticket; reject and ask the agent to restage",
            ));
        };
        if live_sha != review_req.bundle_sha256 {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "bundle_hash_mismatch",
                "staged virtual buffer hash no longer matches the escalated review bundle; approval rejected fail-closed",
            ));
        }

        // Phase 3a (under `self.db` lock): record `commit_parity.human_approved`, bind one-time
        // token to `bundle_sha256`, thaw `pending -> claimed`, and queue AI notice.
        let (updated_ticket, approval_token, note_id, notice_id) = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            repo::approve_ticket_parity_review(
                conn.conn(),
                &ws.id,
                &ticket.id,
                &username,
                &live_sha,
                note,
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
                    "ticket is no longer pending human commit parity review",
                ),
                repo::TicketError::Duplicate(msg) => {
                    ApiError::owned(StatusCode::CONFLICT, "lock_conflict", msg)
                }
                _ => ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                ),
            })?
        };

        // Phase 4a (outside `self.db` lock): unfreeze virtual buffers so agent can commit.
        {
            let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
            ve.unfreeze_ticket(&ws.id, &ticket.id);
        }

        let sse_payload = json!({
            "workspace_id": ws.id,
            "ticket_id": updated_ticket.id,
            "state": updated_ticket.state,
            "decision": "approve",
            "bundle_sha256": live_sha,
            "reviewed_by": username,
            "note": note,
            "action": "parity_review_approved",
        })
        .to_string();
        state
            .control
            .publish_event("ticket.parity_review_decided", sse_payload.clone());
        state.control.publish_event("ticket.updated", sse_payload);

        return Ok((
            StatusCode::OK,
            Json(json!({
                "data": {
                    "ticket_id": updated_ticket.id,
                    "state": updated_ticket.state,
                    "decision": "approve",
                    "bundle_sha256": live_sha,
                    "approval_token_id": approval_token,
                    "reviewed_by": username,
                    "note": note,
                    "note_id": note_id,
                    "notice_id": notice_id,
                }
            })),
        )
            .into_response());
    }

    // Reject path: record `commit_parity.human_rejected`, thaw `pending -> claimed`, send
    // operator guidance note + piggyback notice, and unfreeze virtual buffers.
    let (updated_ticket, note_id, notice_id) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        repo::reject_ticket_parity_review(
            conn.conn(),
            &ws.id,
            &ticket.id,
            &username,
            &review_req.bundle_sha256,
            note,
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
                "ticket is no longer pending human commit parity review",
            ),
            repo::TicketError::Duplicate(msg) => {
                ApiError::owned(StatusCode::CONFLICT, "lock_conflict", msg)
            }
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };

    {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        ve.unfreeze_ticket(&ws.id, &ticket.id);
    }

    let sse_payload = json!({
        "workspace_id": ws.id,
        "ticket_id": updated_ticket.id,
        "state": updated_ticket.state,
        "decision": "reject",
        "bundle_sha256": review_req.bundle_sha256,
        "reviewed_by": username,
        "note": note,
        "action": "parity_review_rejected",
    })
    .to_string();
    state
        .control
        .publish_event("ticket.parity_review_decided", sse_payload.clone());
    state.control.publish_event("ticket.updated", sse_payload);

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": updated_ticket.id,
                "state": updated_ticket.state,
                "decision": "reject",
                "bundle_sha256": review_req.bundle_sha256,
                "reviewed_by": username,
                "note": note,
                "note_id": note_id,
                "notice_id": notice_id,
            }
        })),
    )
        .into_response())
}
