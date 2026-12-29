//! Ticket listing, detail, diff, operator notes, deletion, and review/lifecycle endpoints.

use std::path::PathBuf;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::knowledges;
use mcp_studio_core::tickets::NoteCategory;
use mcp_studio_storage::tickets as repo;

use super::{
    AddNoteBody, ApproveRequestBody, DeleteTicketBody, ExtendClaimBody, OverrideVerificationBody,
    RejectRequestBody, ReleaseOwnershipBody, ReviewRequestBody, SetPriorityBody, TicketDiffQuery,
    TicketsQuery, db_error_logged, ensure_workspace, list_ticket_srp_waivers_json, note_json,
    resolve_actor_username, ticket_srp_split_json, ticket_summary_json, verification_gate_json,
};

use super::diff_redact::{
    MAX_SINGLE_FILE_DIFF_BYTES, MAX_TICKET_DIFF_BYTES, redact_unified_diff, truncate_diff_utf8,
};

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
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id)
            .map_err(|e| db_error_logged(&state, "failed to load session aliases", e))?;
        let mut out = Vec::with_capacity(list.len());
        for t in &list {
            let contracts = repo::list_contracts(conn.conn(), &ws.id, &t.id).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            let notes = repo::list_ticket_notes(conn.conn(), &ws.id, &t.id).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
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
    let tree_stamp = state
        .runtime
        .effective_ticket_tree_stamp(&ws.id, &ticket_id)
        .unwrap_or_default();

    let (mut detail, parity_snapshot, is_parity_pending, manifest) = {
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
        let contracts = repo::list_contracts(conn.conn(), &ws.id, &t.id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let refs = repo::refs_of(conn.conn(), &ws.id, &t.id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let notes = repo::list_ticket_notes(conn.conn(), &ws.id, &t.id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let pending = notes.iter().filter(|n| n.acked_at.is_none()).count();
        let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn.conn(), &ws.id)
            .map_err(|e| db_error_logged(&state, "failed to load session aliases", e))?;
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
        let mut audit_stmt = conn
            .conn()
            .prepare(
                "SELECT id, actor_type, actor_id, action, metadata_json, created_at
                 FROM audit_log
                 WHERE workspace_id = ?1 AND target_type = 'ticket' AND target_id = ?2
                 ORDER BY created_at DESC LIMIT 30",
            )
            .map_err(|e| db_error_logged(&state, "failed to prepare ticket audit query", e))?;
        let audit_iter = audit_stmt
            .query_map(rusqlite::params![&ws.id, &t.id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "actor_type": r.get::<_, String>(1)?,
                    "actor_id": r.get::<_, Option<String>>(2)?,
                    "action": r.get::<_, String>(3)?,
                    "metadata": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!({})),
                    "created_at": r.get::<_, i64>(5)?,
                }))
            })
            .map_err(|e| db_error_logged(&state, "failed to query ticket audit rows", e))?;
        for row in audit_iter {
            audit_rows.push(
                row.map_err(|e| db_error_logged(&state, "failed to decode ticket audit row", e))?,
            );
        }

        let mut locks = Vec::new();
        let mut lock_stmt = conn
            .conn()
            .prepare(
                "SELECT path, symbol FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY path, symbol",
            )
            .map_err(|e| db_error_logged(&state, "failed to prepare ticket locks query", e))?;
        let lock_iter = lock_stmt
            .query_map(rusqlite::params![&ws.id, &t.id], |r| {
                Ok(json!({
                    "path": r.get::<_, String>(0)?,
                    "symbol": r.get::<_, String>(1)?,
                }))
            })
            .map_err(|e| db_error_logged(&state, "failed to query ticket locks", e))?;
        for row in lock_iter {
            locks.push(
                row.map_err(|e| db_error_logged(&state, "failed to decode ticket lock row", e))?,
            );
        }

        let verification_gates = mcp_studio_storage::commands::evaluate_ticket_verification_gates(
            conn.conn(),
            &ws.id,
            &t.id,
            &tree_stamp,
        )
        .unwrap_or_default();
        let all_gates_passed = verification_gates.iter().all(|g| g.verified_ok);
        let verification_overridden = audit_rows
            .iter()
            .any(|row| row["action"].as_str() == Some("ticket.verification_override"));

        let srp_waivers = list_ticket_srp_waivers_json(conn.conn(), &ws.id, &t.id)?;
        let srp_split = ticket_srp_split_json(&t);
        let parity_snapshot = repo::latest_parity_review_snapshot(conn.conn(), &ws.id, &t.id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
        let is_parity_pending =
            mcp_studio_core::tickets::is_pending_parity_review(&t.state, &t.pending_reason);
        let manifest = repo::parse_ticket_files(&t.files_json);

        let body = json!({
            "ticket": ticket_summary_json(&t, session_alias, created_by_alias, contracts.len(), pending),
            "srp_split": srp_split,
            "srp_waivers": srp_waivers,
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
            "verification_gates": verification_gates.iter().map(verification_gate_json).collect::<Vec<_>>(),
            "verification_summary": {
                "required_count": verification_gates.len(),
                "passed_count": verification_gates.iter().filter(|g| g.verified_ok).count(),
                "all_passed": all_gates_passed,
                "overridden": verification_overridden,
            },
            "audit": audit_rows,
        });
        (body, parity_snapshot, is_parity_pending, manifest)
    };

    let current_bundle_sha256 = if parity_snapshot.is_some() && is_parity_pending {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        match ve.compute_ticket_bundle_sha256(&ws.id, &ticket_id, &manifest) {
            Ok(sha) => sha,
            Err(e) => {
                state.control.logger.warn(
                    "failed to compute live bundle_sha256 for ticket parity review detail",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("ticket_id", &ticket_id),
                        crate::logging::field("error", &e),
                    ],
                );
                None
            }
        }
    } else {
        None
    };
    if let Some(obj) = detail.as_object_mut() {
        obj.insert(
            "parity_review".to_string(),
            super::parity_review::build_parity_review_json(
                parity_snapshot,
                current_bundle_sha256,
                is_parity_pending,
            ),
        );
    }

    Ok((StatusCode::OK, Json(json!({ "data": detail }))).into_response())
}

/// `GET /api/v1/workspaces/{id}/tickets/{ticket_id}/diff?path=` (`F33` / `T-33.1`)
/// Read-only Unified Diff Inspector for active virtual buffers and recent ticket commits:
/// - Protected by `ResourceGovernor` `MemoryClaimGuard` (`D48`)
/// - Enforces workspace `ignored_paths`, `knowledge_dir` exclusion, and safe relative paths
/// - Redacts sensitive secret lines (`API_KEY`, `Bearer`, private keys) and caps output bytes
pub async fn ticket_diff(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    Query(q): Query<TicketDiffQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let path_filter = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            mcp_studio_core::tickets::normalize_manifest_path(raw).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "invalid relative file path filter",
                )
            })
        })
        .transpose()?;

    let (ticket, manifest_targets, ignored_paths) = {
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
        let targets = repo::parse_ticket_files(&t.files_json);
        let ignored = state
            .runtime
            .parse_workspace_ignored_paths(&ws.ignored_paths_json)
            .map_err(|f| {
                ApiError::owned(StatusCode::INTERNAL_SERVER_ERROR, "db_error", f.message)
            })?;
        (t, targets, ignored)
    };

    // Reserve memory upfront via ResourceGovernor before materializing virtual buffers (`D48`).
    let est_bytes = {
        let ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        ve.estimate_ticket_buffer_bytes(&ws.id, &ticket.id)
    };
    let _mem_guard = state
        .runtime
        .claim_memory(
            est_bytes,
            mcp_studio_core::resources::ClaimPriority::Interactive,
        )
        .await
        .map_err(|f| {
            let mut err = ApiError::owned(
                StatusCode::SERVICE_UNAVAILABLE,
                "memory_pressure",
                f.message,
            );
            if let Some(ms) = f.retry_after_ms {
                let secs = i64::try_from(ms.div_ceil(1000)).unwrap_or(1).max(1);
                err = err.with_retry_after(secs);
            }
            err
        })?;

    // Inspect active virtual buffers for this ticket (never nests `self.db` and `self.virtual_editor`).
    let buffer_entries = {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        ve.inspect_ticket_buffers(&ws.id, &ticket.id).map_err(|e| {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "buffer_inspect_failed", e)
        })?
    };

    let mut files_out: Vec<Value> = Vec::new();
    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut remaining_budget = MAX_TICKET_DIFF_BYTES;
    let mut total_added = 0usize;
    let mut total_removed = 0usize;
    let mut any_truncated = false;
    let mut any_redacted = false;
    let mut excluded_ignored = 0usize;

    let is_path_blocked = |rel_path: &str| -> bool {
        if mcp_studio_core::editor::buffer::safe_relative(rel_path).is_none() {
            return true;
        }
        if crate::virtual_editor::is_knowledges_path_in(rel_path, &ws.knowledge_dir) {
            return true;
        }
        mcp_studio_core::policy::is_ignored(rel_path, &ignored_paths)
    };

    for item in buffer_entries {
        if let Some(ref filter) = path_filter
            && &item.path != filter
        {
            continue;
        }
        if is_path_blocked(&item.path) {
            excluded_ignored += 1;
            continue;
        }
        seen_paths.insert(item.path.clone());

        let symbols: Vec<String> = manifest_targets
            .iter()
            .filter(|ft| ft.path == item.path)
            .filter_map(|ft| ft.symbol.clone())
            .collect();

        let compact = mcp_studio_core::editor::diff::build_unified_diff(
            &item.path,
            &item.before_text,
            &item.after_text,
            3,
        );
        let (redacted_diff, file_redacted) = redact_unified_diff(&compact.unified_diff);
        if file_redacted {
            any_redacted = true;
        }
        let file_cap = remaining_budget.min(MAX_SINGLE_FILE_DIFF_BYTES);
        let (bounded_diff, file_trunc) = truncate_diff_utf8(&redacted_diff, file_cap);
        if file_trunc {
            any_truncated = true;
        }
        remaining_budget = remaining_budget.saturating_sub(bounded_diff.len());
        total_added = total_added.saturating_add(compact.lines_added);
        total_removed = total_removed.saturating_add(compact.lines_removed);

        files_out.push(json!({
            "path": item.path,
            "source": "virtual_buffer",
            "op": item.op,
            "symbols": symbols,
            "frozen": item.frozen,
            "staged_delete": item.staged_delete,
            "edit_count": item.edit_count,
            "has_changes": compact.lines_added > 0 || compact.lines_removed > 0 || item.staged_delete,
            "lines_added": compact.lines_added,
            "lines_removed": compact.lines_removed,
            "before_hash": compact.before_hash,
            "after_hash": compact.after_hash,
            "unified_diff": bounded_diff,
            "truncated": file_trunc,
            "redacted": file_redacted,
        }));
    }

    // Fallback: include latest non-reverted committed provenance diffs for manifest files not currently open in a buffer.
    let prov_entries = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::edit_provenance::list_provenance(
            conn.conn(),
            &ws.id,
            None,
            Some(&ticket.id),
            100,
        )
        .unwrap_or_default()
    };
    for prov in prov_entries {
        if prov.reverted_at.is_some() || seen_paths.contains(&prov.path) {
            continue;
        }
        if let Some(ref filter) = path_filter
            && &prov.path != filter
        {
            continue;
        }
        if is_path_blocked(&prov.path) {
            excluded_ignored += 1;
            continue;
        }
        seen_paths.insert(prov.path.clone());

        let symbols: Vec<String> = manifest_targets
            .iter()
            .filter(|ft| ft.path == prov.path)
            .filter_map(|ft| ft.symbol.clone())
            .collect();

        let mut added = 0usize;
        let mut removed = 0usize;
        for line in prov.unified_diff.lines() {
            if line.starts_with('+') && !line.starts_with("+++ ") {
                added += 1;
            } else if line.starts_with('-') && !line.starts_with("--- ") {
                removed += 1;
            }
        }
        let (redacted_diff, file_redacted) = redact_unified_diff(&prov.unified_diff);
        if file_redacted {
            any_redacted = true;
        }
        let file_cap = remaining_budget.min(MAX_SINGLE_FILE_DIFF_BYTES);
        let (bounded_diff, file_trunc) = truncate_diff_utf8(&redacted_diff, file_cap);
        if file_trunc {
            any_truncated = true;
        }
        remaining_budget = remaining_budget.saturating_sub(bounded_diff.len());
        total_added = total_added.saturating_add(added);
        total_removed = total_removed.saturating_add(removed);

        files_out.push(json!({
            "path": prov.path,
            "source": "committed_provenance",
            "op": prov.op,
            "symbols": symbols,
            "frozen": false,
            "staged_delete": prov.op == "deleted",
            "edit_count": 1,
            "has_changes": true,
            "lines_added": added,
            "lines_removed": removed,
            "before_hash": prov.before_hash,
            "after_hash": prov.after_hash,
            "unified_diff": bounded_diff,
            "truncated": file_trunc,
            "redacted": file_redacted,
        }));
    }

    let srp_waivers = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        list_ticket_srp_waivers_json(conn.conn(), &ws.id, &ticket.id)?
    };
    let srp_split = ticket_srp_split_json(&ticket);

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws.id,
                "ticket_id": ticket.id,
                "ticket_state": ticket.state,
                "srp_split": srp_split,
                "srp_waivers": srp_waivers,
                "files": files_out,
                "summary": {
                    "file_count": files_out.len(),
                    "total_lines_added": total_added,
                    "total_lines_removed": total_removed,
                    "truncated": any_truncated,
                    "redacted": any_redacted,
                    "excluded_ignored": excluded_ignored,
                    "waiver_count": srp_waivers.len(),
                }
            }
        })),
    )
        .into_response())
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
        let author = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        let uname = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        let req_type = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let existing = repo::get_ticket(conn.conn(), &ws.id, &ticket_id)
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
            existing.ticket_type.unwrap_or_else(|| "bugfix".to_string())
        };
        let (_, targets) =
            mcp_studio_core::tickets::parse_and_normalize_manifest(Some(&req_type), Some(fv), None)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_files",
                        "invalid files manifest",
                    )
                })?;
        let ignored_paths = state
            .runtime
            .parse_workspace_ignored_paths(&ws.ignored_paths_json)
            .map_err(|f| {
                ApiError::owned(StatusCode::INTERNAL_SERVER_ERROR, "db_error", f.message)
            })?;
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
        Some(serde_json::to_string(&targets).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to serialize files manifest",
            )
        })?)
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
        Some(serde_json::to_string(&normalized).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to serialize knowledge_refs",
            )
        })?)
    } else {
        None
    };

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
                "ticket is not in 'requested', 'under_review', or 'emergency' state",
            ),
            repo::TicketError::DuplicateActiveBugfix { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "duplicate_active_bugfix",
                "revised files overlap an existing active bugfix/refactor ticket",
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
                "ticket is not in 'requested' or 'under_review' state",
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

fn execute_ticket_lifecycle_action(
    state: &SharedState,
    headers: &HeaderMap,
    workspace_id: &str,
    ticket_id: &str,
    invalid_state_msg: &'static str,
    op: impl FnOnce(
        &rusqlite::Connection,
        &str,
        &str,
        &str,
        i64,
    ) -> Result<repo::Ticket, repo::TicketError>,
) -> Result<(mcp_studio_storage::workspaces::Workspace, repo::Ticket), ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(state, headers, now)?;
    require_csrf(headers, &auth)?;
    let ws = ensure_workspace(state, workspace_id)?;
    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(state, conn.conn(), auth.user_id)?;
        op(conn.conn(), &ws.id, ticket_id, &username, now).map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::InvalidTransition { .. } => {
                ApiError::new(StatusCode::CONFLICT, "invalid_state", invalid_state_msg)
            }
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            ),
        })?
    };
    Ok((ws, ticket))
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/release-ownership` (D40)
pub async fn ticket_release_ownership(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReleaseOwnershipBody>,
) -> Result<Response, ApiError> {
    let (ws, ticket) = execute_ticket_lifecycle_action(
        &state,
        &headers,
        &id,
        &ticket_id,
        "cannot release ownership on a completed or cancelled ticket",
        |conn, ws_id, tid, actor, now| {
            repo::release_ticket_ownership(
                conn,
                ws_id,
                tid,
                body.reason.trim(),
                "user",
                Some(actor),
                now,
            )
        },
    )?;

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

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/review-request` (`I2-C.4`)
pub async fn ticket_review_request(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReviewRequestBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        let res = if body.resume {
            repo::resume_ticket_request_from_review(
                conn.conn(),
                &ws.id,
                &ticket_id,
                "user",
                Some(&username),
                now,
            )
        } else {
            repo::start_ticket_request_review(
                conn.conn(),
                &ws.id,
                &ticket_id,
                "user",
                Some(&username),
                now,
            )
        };
        res.map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::InvalidTransition { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "ticket is not in 'requested' or 'under_review' state",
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
            "action": "review_request",
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "emergency_at": ticket.emergency_at,
                "escalation_paused_remaining_ms": ticket.escalation_paused_remaining_ms,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/extend-claim` (`I2-C.3`)
pub async fn ticket_extend_claim(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ExtendClaimBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;
    let extend_ms = body
        .extend_ms
        .unwrap_or(mcp_studio_core::tickets::MAX_CLAIM_EXTEND_MS);

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        repo::extend_ticket_claim(
            conn.conn(),
            &ws.id,
            &ticket_id,
            &username,
            None,
            true,
            extend_ms,
            now,
        )
        .map_err(|e| match e {
            repo::TicketError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "ticket_not_found",
                "ticket not found",
            ),
            repo::TicketError::Duplicate(_) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_extend_ms",
                "extend_ms must be in 1..=600000 ms (max 10 minutes)",
            ),
            repo::TicketError::InvalidTransition { .. } => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "ticket is not in an active claimed/in_progress/unfinished state",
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
            "action": "extend_claim",
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "claim_expires_at": ticket.claim_expires_at,
                "claim_hold_at": ticket.claim_hold_at,
                "claim_extended_count": ticket.claim_extended_count,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/priority` (`I2-C.3`)
pub async fn ticket_set_priority(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SetPriorityBody>,
) -> Result<Response, ApiError> {
    let (ws, ticket) = execute_ticket_lifecycle_action(
        &state,
        &headers,
        &id,
        &ticket_id,
        "cannot set priority on ticket in current state",
        |conn, ws_id, tid, actor, now| {
            repo::set_ticket_priority_session(
                conn,
                ws_id,
                tid,
                body.priority_session_id.as_deref(),
                "user",
                Some(actor),
                now,
            )
        },
    )?;

    state.control.publish_event(
        "ticket.updated",
        json!({
            "workspace_id": ws.id,
            "ticket_id": ticket.id,
            "state": ticket.state,
            "priority_session_id": ticket.priority_session_id,
            "action": "set_priority",
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "ticket_id": ticket.id,
                "state": ticket.state,
                "priority_session_id": ticket.priority_session_id,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/override-verification` (`T-32.2`)
/// Explicit Dashboard operator override for required command verification gates.
/// Requires a non-empty `reason`, writes an explicit `audit_log` entry, and optionally
/// transitions the ticket directly to `done` (`mark_done`, default `true`).
pub async fn ticket_override_verification(
    State(state): State<SharedState>,
    Path((id, ticket_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<OverrideVerificationBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "override_reason_required",
            "reason is required to override ticket verification gates",
        ));
    }

    let tree_stamp = state
        .runtime
        .effective_ticket_tree_stamp(&ws.id, &ticket_id)
        .unwrap_or_default();

    let (updated_ticket, bypassed_gates, username) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let existing = repo::get_ticket(conn.conn(), &ws.id, &ticket_id)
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
        if matches!(existing.state.as_str(), "done" | "cancelled") {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "invalid_state",
                "cannot override verification gates on an already completed or cancelled ticket",
            ));
        }

        let gates = mcp_studio_storage::commands::evaluate_ticket_verification_gates(
            conn.conn(),
            &ws.id,
            &existing.id,
            &tree_stamp,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let bypassed: Vec<Value> = gates
            .iter()
            .filter(|g| !g.verified_ok)
            .map(|g| {
                json!({
                    "command_id": g.command_id,
                    "alias": g.alias,
                    "status": g.status,
                    "exit_code": g.exit_code,
                })
            })
            .collect();

        let uname = resolve_actor_username(&state, conn.conn(), auth.user_id)?;

        repo::audit(
            conn.conn(),
            "user",
            Some(&uname),
            "ticket.verification_override",
            Some(&ws.id),
            Some("ticket"),
            Some(&existing.id),
            &json!({
                "reason": reason,
                "from_state": existing.state,
                "mark_done": body.mark_done,
                "bypassed_gates": bypassed,
            })
            .to_string(),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;

        let final_ticket = if body.mark_done {
            let transitioned = repo::transition(
                conn.conn(),
                &ws.id,
                &existing.id,
                mcp_studio_core::tickets::TicketState::Done,
                mcp_studio_core::tickets::Actor::User,
                Some(&uname),
                reason,
                now,
            )
            .map_err(|e| match e {
                repo::TicketError::InvalidTransition { .. } => ApiError::new(
                    StatusCode::CONFLICT,
                    "invalid_state",
                    "ticket cannot transition to done from its current state",
                ),
                _ => ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                ),
            })?;
            if let Err(e) =
                mcp_studio_storage::profile::record_workspace_audit_change(conn.conn(), &ws.id, now)
            {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to record workspace audit change on ticket.verification_override",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("ticket_id", &transitioned.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
            }
            transitioned
        } else {
            existing
        };

        (final_ticket, bypassed, uname)
    };

    state.control.logger.info(
        "ticket verification gate overridden by operator",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("ticket_id", &updated_ticket.id),
            crate::logging::field("operator", &username),
            crate::logging::field("state", &updated_ticket.state),
        ],
    );

    if body.mark_done {
        state.control.publish_event(
            "ticket.updated",
            json!({
                "workspace_id": ws.id,
                "ticket_id": updated_ticket.id,
                "state": updated_ticket.state,
                "action": "verification_override",
                "overridden_by": username,
            })
            .to_string(),
        );
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "overridden": true,
                "ticket_id": updated_ticket.id,
                "state": updated_ticket.state,
                "reason": reason,
                "overridden_by": username,
                "bypassed_gates": bypassed_gates,
            }
        })),
    )
        .into_response())
}
