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

#[cfg(test)]
mod tests;

fn resolve_actor_username(
    state: &SharedState,
    conn: &rusqlite::Connection,
    user_id: i64,
) -> Result<String, ApiError> {
    let user = mcp_studio_storage::accounts::get_user(conn).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "failed to resolve operator username",
            &[crate::logging::field("error", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        )
    })?;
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

const MAX_TICKET_DIFF_BYTES: usize = 256 * 1024;
const MAX_SINGLE_FILE_DIFF_BYTES: usize = 96 * 1024;

fn redact_secret_assignment_line(content: &str) -> Option<String> {
    // Handle `KEY = value` or `KEY: value` patterns when `KEY` matches sensitive key rules.
    for sep in ['=', ':'] {
        if let Some((lhs, rhs)) = content.split_once(sep) {
            let key_clean = lhs
                .trim()
                .trim_start_matches("export ")
                .trim_start_matches("let ")
                .trim_start_matches("const ")
                .trim_start_matches("var ")
                .trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
            if !key_clean.is_empty()
                && key_clean.len() <= 64
                && key_clean
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                && crate::logging::is_sensitive_key(key_clean)
            {
                let rhs_trim = rhs.trim();
                if rhs_trim.is_empty() || rhs_trim == "{" || rhs_trim == "[" {
                    return None;
                }
                let trailing_comma = if rhs_trim.ends_with(',') { "," } else { "" };
                let core_val = rhs_trim.trim_end_matches(',').trim();
                let masked = if core_val.starts_with('"')
                    && core_val.ends_with('"')
                    && core_val.len() >= 2
                {
                    r#""[REDACTED]""#
                } else if core_val.starts_with('\'')
                    && core_val.ends_with('\'')
                    && core_val.len() >= 2
                {
                    "'[REDACTED]'"
                } else {
                    "[REDACTED]"
                };
                let sep_pad = if sep == ':' && rhs.starts_with(' ') {
                    ": "
                } else if sep == '=' {
                    "="
                } else {
                    ":"
                };
                return Some(format!("{lhs}{sep_pad}{masked}{trailing_comma}"));
            }
        }
    }
    None
}

fn redact_inline_tokens(line: &str) -> (String, bool) {
    let mut out = line.to_string();
    let mut changed = false;
    for prefix in ["Bearer ", "bearer ", "mcs_", "ghp_", "gho_", "sk-"] {
        if let Some(idx) = out.find(prefix) {
            let start_tok = if prefix.ends_with(' ') {
                idx + prefix.len()
            } else {
                idx
            };
            let end_tok = out[start_tok..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                .map(|off| start_tok + off)
                .unwrap_or(out.len());
            if end_tok > start_tok {
                out.replace_range(start_tok..end_tok, "[REDACTED]");
                changed = true;
            }
        }
    }
    (out, changed)
}

/// Redact sensitive secrets (`API_KEY=...`, `Bearer ...`, private keys) inside unified diff lines (`T-33.1`).
pub(crate) fn redact_unified_diff(raw_diff: &str) -> (String, bool) {
    let mut out_lines: Vec<String> = Vec::new();
    let mut any_redacted = false;
    let mut in_private_key = false;

    for raw_line in raw_diff.lines() {
        if raw_line.starts_with("--- ")
            || raw_line.starts_with("+++ ")
            || raw_line.starts_with("@@ ")
        {
            out_lines.push(raw_line.to_string());
            continue;
        }
        let (prefix, body) = match raw_line.chars().next() {
            Some(c @ ('+' | '-' | ' ')) => (Some(c), &raw_line[c.len_utf8()..]),
            _ => (None, raw_line),
        };
        let trimmed = body.trim();
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            in_private_key = true;
            any_redacted = true;
            out_lines.push(match prefix {
                Some(p) => format!("{p}{body}"),
                None => body.to_string(),
            });
            continue;
        }
        if in_private_key {
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                in_private_key = false;
                out_lines.push(match prefix {
                    Some(p) => format!("{p}{body}"),
                    None => body.to_string(),
                });
            } else {
                out_lines.push(match prefix {
                    Some(p) => format!("{p}[REDACTED_PRIVATE_KEY]"),
                    None => "[REDACTED_PRIVATE_KEY]".to_string(),
                });
            }
            continue;
        }

        let (step1, c1) = match redact_secret_assignment_line(body) {
            Some(masked) => (masked, true),
            None => (body.to_string(), false),
        };
        let (step2, c2) = redact_inline_tokens(&step1);
        if c1 || c2 {
            any_redacted = true;
        }
        out_lines.push(match prefix {
            Some(p) => format!("{p}{step2}"),
            None => step2,
        });
    }

    (out_lines.join("\n"), any_redacted)
}

fn truncate_diff_utf8(diff: &str, max_bytes: usize) -> (String, bool) {
    if diff.len() <= max_bytes {
        return (diff.to_string(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !diff.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(nl) = diff[..cut].rfind('\n')
        && nl > 0
    {
        cut = nl;
    }
    (diff[..cut].to_string(), true)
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

fn verification_gate_json(g: &mcp_studio_storage::commands::TicketVerificationGateStatus) -> Value {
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
            "verification_gates": verification_gates.iter().map(verification_gate_json).collect::<Vec<_>>(),
            "verification_summary": {
                "required_count": verification_gates.len(),
                "passed_count": verification_gates.iter().filter(|g| g.verified_ok).count(),
                "all_passed": all_gates_passed,
                "overridden": verification_overridden,
            },
            "audit": audit_rows,
        })
    };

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

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws.id,
                "ticket_id": ticket.id,
                "ticket_state": ticket.state,
                "files": files_out,
                "summary": {
                    "file_count": files_out.len(),
                    "total_lines_added": total_added,
                    "total_lines_removed": total_removed,
                    "truncated": any_truncated,
                    "redacted": any_redacted,
                    "excluded_ignored": excluded_ignored,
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
        let (_, targets) =
            mcp_studio_core::tickets::parse_and_normalize_manifest(Some("bugfix"), Some(fv), None)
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let ticket = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        repo::set_ticket_priority_session(
            conn.conn(),
            &ws.id,
            &ticket_id,
            body.priority_session_id.as_deref(),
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
                "cannot set priority on ticket in current state",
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

    let (rep_policy, session_entries) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cap_policy = mcp_studio_storage::capability::get_workspace_policy(conn.conn(), &ws.id)
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load workspace capability policy",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
        let raw_sessions =
            mcp_studio_storage::mcp_sessions::list_active_sessions(conn.conn(), &ws.id, now)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    )
                })?;
        let mut out = Vec::with_capacity(raw_sessions.len());
        for s in raw_sessions {
            let manifest = mcp_studio_storage::capability::get_session_manifest(
                conn.conn(),
                &ws.id,
                &s.session_key,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session capability manifest",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            let profile = mcp_studio_storage::capability::get_session_profile(
                conn.conn(),
                &ws.id,
                &s.session_key,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session capability profile",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            let reputations = mcp_studio_storage::reputation::list_session_reputations(
                conn.conn(),
                &ws.id,
                &manifest,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session reputations",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            out.push((s, manifest, profile, reputations));
        }
        (cap_policy.reputation_policy(), out)
    };
    let sessions: Vec<Value> = session_entries
        .iter()
        .map(|(s, manifest, profile, reputations)| {
            let mut obj = session_record_json(s);
            let breaker = state
                .runtime
                .inspect_session_breaker(&ws.id, &s.session_key, now);
            let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                manifest,
                reputations,
                &rep_policy,
                now,
            );
            let mut total_obs: u64 = 0;
            let mut rep_models = Vec::with_capacity(manifest.len());
            for m in manifest {
                let rec = mcp_studio_core::reputation::lookup_reputation(reputations, m);
                let eff = mcp_studio_core::reputation::compute_effective_reputation(
                    rec,
                    &rep_policy,
                    now,
                );
                total_obs = total_obs.saturating_add(eff.total_observations);
                rep_models.push(json!({
                    "model_entry_key": m.model_entry_key,
                    "provider": m.provider,
                    "family": m.family,
                    "version": m.version,
                    "effort": m.effort.as_str(),
                    "tickets_completed": rec.map_or(0, |r| r.tickets_completed),
                    "tickets_rejected": rec.map_or(0, |r| r.tickets_rejected),
                    "disputes_lost": rec.map_or(0, |r| r.disputes_lost),
                    "raw_rate": eff.raw_rate,
                    "effective_rate": eff.effective_rate,
                    "total_observations": eff.total_observations,
                    "is_cold_start": eff.is_cold_start,
                    "is_stale": eff.is_stale,
                    "decay_factor": eff.decay_factor,
                    "derived_tier": eff.derived_tier.as_str(),
                    "measured_at": rec.map_or(0, |r| r.measured_at),
                }));
            }
            if let Some(map) = obj.as_object_mut() {
                map.insert(
                    "circuit_breaker".to_string(),
                    serde_json::to_value(&breaker).unwrap_or_else(|_| json!({"status": "healthy"})),
                );
                map.insert(
                    "available_window".to_string(),
                    json!(profile.available_window.as_str()),
                );
                map.insert("env_report".to_string(), json!(profile.env_report));
                map.insert("derived_tier".to_string(), json!(derived_tier.as_str()));
                map.insert("model_manifest".to_string(), json!(manifest));
                map.insert(
                    "reputation".to_string(),
                    json!({
                        "derived_tier": derived_tier.as_str(),
                        "total_observations": total_obs,
                        "decay_days": rep_policy.decay_days,
                        "cold_start_rate": rep_policy.cold_start_rate,
                        "min_samples": rep_policy.min_samples,
                        "models": rep_models,
                    }),
                );
            }
            obj
        })
        .collect();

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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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

/// `POST /api/v1/workspaces/{id}/sessions/{session_id}/reset-breaker` — operator reset for
/// a session's runaway loop circuit breaker (CSRF-protected + audited, F34: T-34.2).
pub async fn workspace_session_reset_breaker(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let was_tracked = state.runtime.reset_session_breaker(&ws.id, &session_id);
    let status = state
        .runtime
        .inspect_session_breaker(&ws.id, &session_id, now);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        let meta = json!({
            "workspace_id": ws.id,
            "session_id": session_id,
            "was_tracked": was_tracked,
        })
        .to_string();
        if let Err(e) = mcp_studio_storage::accounts::insert_audit(
            conn.conn(),
            "user",
            Some(&username),
            "session.circuit_breaker_reset",
            Some("mcp_session"),
            Some(&session_id),
            None,
            &meta,
            now,
        ) {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to write audit_log for session.circuit_breaker_reset",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("session_id", &session_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
        }
    }

    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id, "session_id": session_id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws.id,
                "session_id": session_id,
                "reset": true,
                "was_tracked": was_tracked,
                "circuit_breaker": status,
            }
        })),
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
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
        Json(json!({ "data": { "plan": plan_summary_json(&updated, &prog) } })),
    )
        .into_response())
}
