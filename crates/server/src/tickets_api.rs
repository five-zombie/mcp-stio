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
        let ignored: Vec<String> = serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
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
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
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
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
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
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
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

        let uname = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));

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
            .unwrap_or_default();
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
            .unwrap_or_default();
            let profile = mcp_studio_storage::capability::get_session_profile(
                conn.conn(),
                &ws.id,
                &s.session_key,
            )
            .unwrap_or_default();
            let reputations = mcp_studio_storage::reputation::list_session_reputations(
                conn.conn(),
                &ws.id,
                &manifest,
            )
            .unwrap_or_default();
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
        let username = mcp_studio_storage::accounts::get_user(conn.conn())
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| format!("user:{}", auth.user_id));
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
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t1.id } }),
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
                mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), &ws.id)
                    .unwrap();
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
        rt.call_in_workspace(
            &ws.id,
            "agent-1",
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t1.id } }),
        )
        .await
        .unwrap();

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
                    "arguments": { "ticket_id": t_work.id }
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
                    command:
                        "test -f probe_ok && echo PROBE_PASSED || (echo PROBE_FAILED && exit 1)"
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
}
