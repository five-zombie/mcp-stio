//! Virtual editor buffers, CoW branches, edit provenance, AST symbol mutations,
//! `symbol.transform`, atomic commit, and pending merge (`D28`, `D30`, `D31`, `AUD-16`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::batch::{CompiledBatchPred, compile_capture_where_predicates, eval_capture_where};
use super::{
    ToolRuntime, ensure_ticket_lock, fail, path_in_scope, resolve_effective_file_targets,
    ticket_owned_by, verify_ticket_holds_lock, workspace_knowledge_dir, workspace_project_dir,
};

struct SymbolTransformPreviewSpec<'a> {
    query_src: &'a str,
    replacement: &'a str,
    target_capture: Option<&'a str>,
    compiled_where: &'a [(String, CompiledBatchPred)],
    max_matches: usize,
}

impl ToolRuntime {
    pub(super) fn handle_buffer_open(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let raw_rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let norm_path = domain::normalize_manifest_path(raw_rel_path)
            .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
        let owner = args
            .get("owner")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(agent_id);
        let lock_symbol = args
            .get("symbol")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let expires_in_ms = args
            .get("expires_in_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(domain::DEFAULT_VIRTUAL_SESSION_TTL_MS);
        if expires_in_ms <= 0 || expires_in_ms > domain::MAX_VIRTUAL_SESSION_TTL_MS {
            return Err(ToolFailure::new(
                "invalid_params",
                format!(
                    "expires_in_ms must be in 1..={} ms (max 30 minutes)",
                    domain::MAX_VIRTUAL_SESSION_TTL_MS
                ),
            ));
        }
        let base_versions: Vec<(String, i64)> = args
            .get("base_versions")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                    .collect()
            })
            .unwrap_or_default();

        let (proj_dir, restored, matching_targets) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            if crate::virtual_editor::is_knowledges_path_in(&norm_path, &ws.knowledge_dir) {
                let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!(
                        "virtual:write cannot touch {kdir}/; use knowledge.list / knowledge.read / knowledge.write instead"
                    ),
                ));
            }
            let dir = PathBuf::from(&ws.project_dir);
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            let enforce_trusted = !self.trusted_dir_projects.is_empty();
            mcp_studio_core::policy::resolve_safe_path(
                &dir,
                &norm_path,
                &ignored,
                enforce_trusted,
                &self.trusted_dir_projects,
            )
            .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

            let mut ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;

            if let Some(ref creator_sid) = ticket.created_by_session_id
                && session_id != Some(creator_sid.as_str())
            {
                return Err(ToolFailure::new(
                    "creator_ownership_locked",
                    format!("ticket '{tid}' is reserved for creator session '{creator_sid}'"),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{tid}' is not owned by this session/agent"),
                ));
            }

            if ticket.claim_hold_at.is_some() {
                return Err(ToolFailure::new(
                    "claim_on_hold",
                    format!(
                        "ticket '{tid}' is on hold after its claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) to continue your held work"
                    ),
                ));
            }
            let mut restored_children = Vec::new();
            if ticket.state == "pending" {
                let (resumed, restored) = repo::resume_pending_ticket_with_session(
                    conn.conn(),
                    workspace_id,
                    tid,
                    agent_id,
                    session_id,
                    expires_in_ms,
                    now,
                )
                .map_err(fail)?;
                ticket = resumed;
                restored_children = restored;
            }
            let st = domain::TicketState::parse(&ticket.state)
                .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
            if !st.allows_work() {
                return Err(ToolFailure::new(
                    "invalid_state",
                    format!(
                        "ticket state '{}' does not allow virtual edits",
                        ticket.state
                    ),
                ));
            }

            // Resolve manifest `FileTarget`s (with backward-compatible fallback to `scope_json`).
            let manifest_targets = resolve_effective_file_targets(&ticket, args);
            if manifest_targets.is_empty() {
                return Err(ToolFailure::new(
                    "scope_denied",
                    "empty scope/files is rejected for virtual:write sessions",
                ));
            }

            let mut matched: Vec<domain::FileTarget> = manifest_targets
                .iter()
                .filter(|t| path_in_scope(&norm_path, std::slice::from_ref(&t.path)))
                .cloned()
                .map(|mut t| {
                    t.path = norm_path.clone();
                    t
                })
                .collect();
            if matched.is_empty() {
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!("path '{norm_path}' is outside the ticket files manifest"),
                ));
            }
            if !lock_symbol.is_empty()
                && matched.iter().all(|t| t.symbol.is_some())
                && !matched
                    .iter()
                    .any(|t| t.symbol.as_deref() == Some(lock_symbol))
            {
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!(
                        "symbol '{lock_symbol}' on '{norm_path}' is outside the ticket files manifest"
                    ),
                ));
            }

            // Verify/acquire locks in `ticket_locks` consistent with manifest targets (T-9.5 / T-11.3).
            for target in &matched {
                let sym = target.symbol.as_deref().unwrap_or(lock_symbol);
                ensure_ticket_lock(conn.conn(), workspace_id, tid, &norm_path, sym)?;
            }
            if !lock_symbol.is_empty() && matched.iter().any(|t| t.symbol.is_none()) {
                // Keep whole-file lock while permitting symbol-targeted open.
                matched.retain(|t| t.symbol.is_none());
            }

            // Set bounded virtual session expiry (`<= 180_000 ms`), bind session_id, & move to `in_progress`.
            conn.conn()
                .execute(
                    "UPDATE tickets SET claim_expires_at = ?1, mcp_session_id = COALESCE(?2, mcp_session_id),
                         state = CASE WHEN state = 'claimed' THEN 'in_progress' ELSE state END, updated_at = ?3
                     WHERE workspace_id = ?4 AND id = ?5",
                    params![now.saturating_add(expires_in_ms), session_id, now, workspace_id, tid],
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;

            (dir, restored_children, matched)
        };

        let create = args.get("create").and_then(|v| v.as_bool());
        let info = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.unfreeze_ticket(workspace_id, tid);
            let _validated_on_commit = &base_versions;
            ve.open_buffer(
                workspace_id,
                &proj_dir,
                tid,
                owner,
                &norm_path,
                &matching_targets,
                create,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        };

        Ok(json!({
            "ticket_id": info.ticket_id,
            "path": info.path,
            "owner": info.owner,
            "op": info.op.as_str(),
            "created": info.created,
            "staged_delete": info.staged_delete,
            "expires_at_ms": now + expires_in_ms,
            "restored_children": restored,
        }))
    }

    #[allow(clippy::too_many_arguments)] // internal guard for virtual editor operations
    fn verify_active_virtual_ticket(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        rel_path: &str,
        lock_symbol: &str,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let expired_now = {
            let conn = mcp_studio_core::lock(&self.db);
            let ticket = repo::get_ticket(conn.conn(), workspace_id, ticket_id)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            if ticket.state == "pending" {
                return Err(ToolFailure::new(
                    "ticket_pending",
                    format!(
                        "ticket '{ticket_id}' is pending ({}); resume with buffer.open first",
                        ticket.pending_reason
                    ),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{ticket_id}' is not owned by this session/agent"),
                ));
            }
            if ticket.claim_hold_at.is_some() {
                return Err(ToolFailure::new(
                    "claim_on_hold",
                    format!(
                        "ticket '{ticket_id}' is on hold after its claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) to continue your held work"
                    ),
                ));
            }
            let mut effective_claim_expires_at = ticket.claim_expires_at;
            let mut auto_extended_s = false;
            if let Some(exp) = ticket.claim_expires_at
                && exp <= now
                && ticket.claim_paused_at.is_none()
                && ticket.effort_estimate == "s"
                && ticket.active_dispute_id.is_none()
                && ticket.claim_extended_count < domain::MAX_CLAIM_EXTEND_COUNT
                && let Some(new_exp) =
                    repo::auto_extend_s_claim(conn.conn(), workspace_id, ticket_id, now)
                        .map_err(fail)?
            {
                effective_claim_expires_at = Some(new_exp);
                auto_extended_s = true;
            }
            if let Some(exp) = effective_claim_expires_at
                && !auto_extended_s
                && exp <= now
                && ticket.claim_paused_at.is_none()
            {
                if ticket.claim_extended_count == 0 {
                    // Enter grace hold instead of rejecting/freezing immediately (I2-C.3).
                    drop(ticket);
                    drop(conn);
                    self.run_janitor_tick(now).map_err(|e| {
                        ToolFailure::new("db_error", format!("janitor tick failed: {e}"))
                    })?;
                    return Err(ToolFailure::new(
                        "claim_on_hold",
                        format!(
                            "ticket '{ticket_id}' claim window expired and entered hold; call ticket.extend_claim (allowed once, max 10 minutes) to resume your held work"
                        ),
                    ));
                }
                // Extended claim already used once and expired again -> expire to `pending` + cascade.
                repo::expire_virtual_session_to_pending(conn.conn(), workspace_id, ticket_id, now)
                    .map_err(fail)?;
                true
            } else {
                let st = domain::TicketState::parse(&ticket.state)
                    .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
                if !st.allows_work() {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        format!(
                            "ticket state '{}' does not allow virtual edits",
                            ticket.state
                        ),
                    ));
                }
                verify_ticket_holds_lock(
                    conn.conn(),
                    workspace_id,
                    ticket_id,
                    rel_path,
                    lock_symbol,
                )?;
                // AUD-17: auto-renew active virtual session lease so long edits don't auto-freeze.
                if let Some(exp) = effective_claim_expires_at {
                    let target_exp = now.saturating_add(domain::DEFAULT_VIRTUAL_SESSION_TTL_MS);
                    if target_exp > exp {
                        conn.conn()
                            .execute(
                                "UPDATE tickets SET claim_expires_at = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                                params![target_exp, now, workspace_id, ticket_id],
                            )
                            .map_err(|e| {
                                ToolFailure::new(
                                    "db_error",
                                    format!("failed to renew virtual session lease: {e}"),
                                )
                            })?;
                    }
                }
                false
            }
        };

        if expired_now {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, ticket_id);
            return Err(ToolFailure::new(
                "ticket_pending",
                format!("virtual session for ticket '{ticket_id}' expired and moved to pending"),
            ));
        }
        Ok(())
    }

    pub(super) fn handle_buffer_patch(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let raw_rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let rel_path = domain::normalize_manifest_path(raw_rel_path)
            .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
        let unit = args.get("unit").and_then(|v| v.as_str()).unwrap_or("");
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "replacement is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());
        let expected_hash = args.get("expected_hash").and_then(|v| v.as_str());
        let target_snippet = args.get("target").and_then(|v| v.as_str());
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(m) = mode
            && !matches!(m, "range" | "snippet" | "replace")
        {
            return Err(ToolFailure::new(
                "invalid_params",
                "mode must be 'range', 'snippet', or 'replace'",
            ));
        }
        let allow_prepend = args
            .get("allow_prepend")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_start = args.get("start").is_some();
        let has_end = args.get("end").is_some();

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            &rel_path,
            unit,
            now,
        )?;

        let out = if mode == Some("replace")
            || (mode.is_none() && target_snippet.is_none() && !has_start && !has_end)
        {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.replace_buffer(
                workspace_id,
                tid,
                branch,
                &rel_path,
                replacement,
                expected_hash,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        } else if mode == Some("snippet") || (mode.is_none() && target_snippet.is_some()) {
            let target = target_snippet.ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "target snippet is required for mode='snippet'",
                )
            })?;
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.patch_buffer_snippet(
                workspace_id,
                tid,
                branch,
                &rel_path,
                unit,
                target,
                replacement,
                expected_hash,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        } else {
            let start = args.get("start").and_then(|v| v.as_u64()).ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "start byte offset is required for range patch (or omit both start and end / set mode='replace' for full-file replacement)",
                )
            })? as usize;
            let end = args.get("end").and_then(|v| v.as_u64()).ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "end byte offset is required for range patch",
                )
            })? as usize;
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.patch_buffer(
                workspace_id,
                tid,
                branch,
                &rel_path,
                unit,
                start,
                end,
                replacement,
                expected_hash,
                allow_prepend,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        };
        {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::commands::invalidate_ticket_verifications(
                conn.conn(),
                workspace_id,
                tid,
            )
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
        }
        self.record_ws_metric(workspace_id, |m| {
            m.patch_ops = m.patch_ops.saturating_add(1);
            m.total_patch_bytes = m.total_patch_bytes.saturating_add(out.patch_bytes as u64);
            m.total_target_file_bytes = m
                .total_target_file_bytes
                .saturating_add(out.target_bytes as u64);
        });
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    pub(super) fn handle_buffer_preview(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        _now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let raw_rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let rel_path = domain::normalize_manifest_path(raw_rel_path)
            .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
        let branch = args.get("branch").and_then(|v| v.as_str());
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("full");
        let content = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            if mode.eq_ignore_ascii_case("skeleton") {
                ve.preview_buffer_skeleton(workspace_id, tid, branch, &rel_path)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?
            } else {
                ve.preview_buffer(workspace_id, tid, branch, &rel_path)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?
            }
        };
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "mode": mode,
            "content": content,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    pub(super) fn handle_buffer_branch(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let branch = args
            .get("branch")
            .or_else(|| args.get("name"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "branch is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        {
            let conn = mcp_studio_core::lock(&self.db);
            let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            if ticket.state == "pending" {
                return Err(ToolFailure::new(
                    "ticket_pending",
                    format!(
                        "ticket '{tid}' is pending ({}); resume with buffer.open first",
                        ticket.pending_reason
                    ),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{tid}' is not owned by this session/agent"),
                ));
            }
            let st = domain::TicketState::parse(&ticket.state)
                .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
            if !st.allows_work() {
                return Err(ToolFailure::new(
                    "invalid_state",
                    format!(
                        "ticket state '{}' does not allow virtual branching",
                        ticket.state
                    ),
                ));
            }
        }

        match tool {
            "buffer.branch" => {
                let (branch_name, path) = {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.create_branch(workspace_id, tid, rel_path, branch, now)
                        .map_err(|e| ToolFailure::new("branch_error", e))?
                };
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch_name,
                    "path": path,
                    "created": true,
                }))
            }
            "buffer.branch_drop" => {
                {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.drop_branch(workspace_id, tid, rel_path, branch)
                        .map_err(|e| ToolFailure::new("branch_error", e))?;
                }
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch.trim(),
                    "dropped": true,
                }))
            }
            "buffer.branch_promote" => {
                let (path, edit_count) = {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.promote_branch(workspace_id, tid, rel_path, branch, now)
                        .map_err(|e| ToolFailure::new("branch_error", e))?
                };
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch.trim(),
                    "path": path,
                    "edit_count": edit_count,
                    "promoted": true,
                }))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown branch tool")),
        }
    }

    pub(super) fn handle_buffer_provenance(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("list");

        if action.eq_ignore_ascii_case("revert") {
            let edit_id = args
                .get("edit_id")
                .or_else(|| args.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", "edit_id is required for revert")
                })?;
            let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);

            let (proj_dir, knowledge_dir, entry) = {
                let conn = mcp_studio_core::lock(&self.db);
                let dir = workspace_project_dir(conn.conn(), workspace_id)
                    .inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "workspace project_dir is not configured",
                        )
                    })?;
                let kdir =
                    workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?;
                let rec = mcp_studio_storage::edit_provenance::get_entry(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "provenance entry not found"))?;
                if rec.reverted_at.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        format!("provenance entry {edit_id} was already reverted"),
                    ));
                }
                (dir, kdir, rec)
            };

            if crate::virtual_editor::is_knowledges_path_in(&entry.path, &knowledge_dir) {
                return Err(ToolFailure::new(
                    "revert_failed",
                    format!("cannot revert {knowledge_dir}/ files via virtual:write"),
                ));
            }

            let (new_hash, unified_diff, revert_op) =
                crate::virtual_editor::revert_provenance_entry(&proj_dir, &entry, force)
                    .map_err(|e| ToolFailure::new("revert_failed", e))?;

            let revert_prov_id = {
                let conn = mcp_studio_core::lock(&self.db);
                let marked = mcp_studio_storage::edit_provenance::mark_reverted(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to mark edit provenance reverted: {e}"),
                    )
                })?;
                let rev_id = mcp_studio_storage::edit_provenance::record_entry_with_session(
                    conn.conn(),
                    workspace_id,
                    &entry.ticket_id,
                    agent_id,
                    session_id,
                    entry.model_entry_key.as_deref(),
                    &entry.path,
                    "reverted",
                    &entry.after_hash,
                    &new_hash,
                    "",
                    &unified_diff,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to record revert edit provenance: {e}"),
                    )
                })?;
                if marked && entry.op != "reverted" {
                    mcp_studio_storage::reputation::record_ticket_reputation_outcome(
                        conn.conn(),
                        workspace_id,
                        &entry.ticket_id,
                        entry.mcp_session_id.as_deref(),
                        entry.model_entry_key.as_deref(),
                        mcp_studio_core::reputation::ReputationOutcome::Rejected,
                        now,
                    )
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new(
                            "db_error",
                            format!("failed to update model reputation on revert: {e}"),
                        )
                    })?;
                }
                let abs = proj_dir.join(&entry.path);
                if abs.exists() {
                    match std::fs::read_to_string(&abs) {
                        Ok(content) => {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                &entry.path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after edit.revert",
                                        "workspace_id": workspace_id,
                                        "path": entry.path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        Err(e) => {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to read reverted file for symbol reindex",
                                    "workspace_id": workspace_id,
                                    "path": entry.path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                } else if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                    conn.conn(),
                    workspace_id,
                    &entry.path,
                ) {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "failed to remove deleted file from symbol index after edit.revert",
                            "workspace_id": workspace_id,
                            "path": entry.path,
                            "error": e.to_string(),
                        })
                    );
                }
                Some(rev_id)
            };

            return Ok(json!({
                "reverted": true,
                "edit_id": edit_id,
                "revert_provenance_id": revert_prov_id,
                "path": entry.path,
                "ticket_id": entry.ticket_id,
                "op": revert_op,
                "new_hash": new_hash,
                "unified_diff": unified_diff,
            }));
        }

        let path_filter = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_filter = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(25);

        let entries = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::edit_provenance::list_provenance(
                conn.conn(),
                workspace_id,
                path_filter,
                ticket_filter,
                limit,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let items: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "ticket_id": e.ticket_id,
                    "agent_id": e.agent_id,
                    "mcp_session_id": e.mcp_session_id,
                    "model_entry_key": e.model_entry_key,
                    "path": e.path,
                    "op": e.op,
                    "before_hash": e.before_hash,
                    "after_hash": e.after_hash,
                    "unified_diff": e.unified_diff,
                    "created_at": e.created_at,
                    "reverted_at": e.reverted_at,
                })
            })
            .collect();

        Ok(json!({
            "entries": items,
            "total": items.len(),
        }))
    }

    pub(super) fn handle_buffer_discard(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        _now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let norm_path = match args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                domain::normalize_manifest_path(raw)
                    .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?,
            ),
            None => None,
        };
        let branch = args
            .get("branch")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(b) = branch {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.drop_branch(workspace_id, tid, norm_path.as_deref(), b)
                .map_err(|e| ToolFailure::new("buffer_error", e))?;
            return Ok(json!({
                "ticket_id": tid,
                "path": norm_path,
                "branch": b,
                "discarded": true,
                "locks_released": 0,
            }));
        }

        let release_locks = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            if let Some(ref p) = norm_path {
                let has_remaining = ve
                    .discard_buffer_path(workspace_id, tid, p)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?;
                !has_remaining
            } else {
                ve.discard_buffer(workspace_id, tid)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?;
                true
            }
        };
        let released = if release_locks {
            let conn = mcp_studio_core::lock(&self.db);
            repo::release_ticket_locks(conn.conn(), workspace_id, tid).map_err(fail)?
        } else {
            0
        };
        Ok(json!({
            "ticket_id": tid,
            "path": norm_path,
            "discarded": true,
            "locks_released": released,
        }))
    }

    fn preview_workspace_symbol_rename(
        &self,
        workspace_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let old_name = args
            .get("old_name")
            .or_else(|| args.get("symbol"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
        let new_name = args
            .get("new_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
        if old_name == new_name {
            return Err(ToolFailure::new(
                "invalid_params",
                "new_name must differ from old_name",
            ));
        }
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, ignored) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            (PathBuf::from(&ws.project_dir), ignored)
        };
        self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;

        let (defs, refs, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let defs = mcp_studio_storage::symbol_index::find_definitions(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let refs = mcp_studio_storage::symbol_index::find_references(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }
            (defs, refs, mpaths)
        };

        let mut affected_set: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for d in &defs {
            affected_set.insert(d.path.clone());
        }
        for r in &refs {
            affected_set.insert(r.path.clone());
        }

        let affected_files: Vec<String> = affected_set.into_iter().collect();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        for p in &affected_files {
            if manifest_paths.contains(p) {
                in_manifest_files.push(p.clone());
            } else {
                out_of_manifest_files.push(p.clone());
            }
        }
        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        let defs_json: Vec<Value> = defs
            .iter()
            .map(|d| {
                json!({
                    "path": d.path,
                    "language": d.language,
                    "name": d.name,
                    "kind": d.kind,
                    "public": d.is_public,
                    "start_line": d.start_line,
                    "end_line": d.end_line,
                    "in_manifest": manifest_paths.contains(&d.path),
                })
            })
            .collect();
        let refs_json: Vec<Value> = refs
            .iter()
            .map(|r| {
                json!({
                    "path": r.path,
                    "name": r.symbol_name,
                    "line": r.line,
                    "column": r.column,
                    "start_byte": r.start_byte,
                    "end_byte": r.end_byte,
                    "in_manifest": manifest_paths.contains(&r.path),
                })
            })
            .collect();

        let total_occurrences = defs_json.len() + refs_json.len();
        let safe_single_file = out_of_manifest_files.is_empty() && affected_files.len() <= 1;

        Ok(json!({
            "preview": true,
            "old_name": old_name,
            "new_name": new_name,
            "ticket_id": ticket_id_opt,
            "definitions": defs_json,
            "references": refs_json,
            "total_occurrences": total_occurrences,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "safe_single_file": safe_single_file,
        }))
    }

    pub(super) fn handle_symbol_op(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        if tool == "symbol.rename"
            && args
                .get("preview")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            return self.preview_workspace_symbol_rename(workspace_id, args, now);
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;

        let (lock_sym, op) = match tool {
            "symbol.replace" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let content = args
                    .get("content")
                    .or_else(|| args.get("new_content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Replace {
                        symbol: sym.to_string(),
                        new_content: content.to_string(),
                    },
                )
            }
            "symbol.insert" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let pos_str = args
                    .get("position")
                    .and_then(|v| v.as_str())
                    .unwrap_or("after");
                let position = match pos_str {
                    "before" => mcp_studio_core::editor::symbol::InsertPosition::Before,
                    "after" => mcp_studio_core::editor::symbol::InsertPosition::After,
                    _ => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            "position must be 'before' or 'after'",
                        ));
                    }
                };
                let text = args
                    .get("text")
                    .or_else(|| args.get("content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "text is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Insert {
                        symbol: sym.to_string(),
                        position,
                        text: text.to_string(),
                    },
                )
            }
            "symbol.rename" => {
                let old_name = args
                    .get("old_name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
                let new_name = args
                    .get("new_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
                (
                    old_name.to_string(),
                    crate::virtual_editor::SymbolOp::Rename {
                        old_name: old_name.to_string(),
                        new_name: new_name.to_string(),
                    },
                )
            }
            "symbol.delete" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Delete {
                        symbol: sym.to_string(),
                        force,
                    },
                )
            }
            _ => {
                return Err(ToolFailure::new("tool_not_found", "unknown symbol tool"));
            }
        };

        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            &lock_sym,
            now,
        )?;

        let out = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.apply_symbol_op(workspace_id, tid, branch, rel_path, op, now)
                .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
        };
        {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::commands::invalidate_ticket_verifications(
                conn.conn(),
                workspace_id,
                tid,
            )
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
        }
        self.record_ws_metric(workspace_id, |m| {
            m.patch_ops = m.patch_ops.saturating_add(1);
            m.total_patch_bytes = m.total_patch_bytes.saturating_add(out.patch_bytes as u64);
            m.total_target_file_bytes = m
                .total_target_file_bytes
                .saturating_add(out.target_bytes as u64);
        });
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "symbol": lock_sym,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
        });
        if tool == "symbol.rename" {
            let sync_target = {
                let conn = mcp_studio_core::lock(&self.db);
                if let (Ok(Some(ws)), Ok(Some(ticket))) = (
                    mcp_studio_storage::workspaces::get(conn.conn(), workspace_id),
                    repo::get_ticket(conn.conn(), workspace_id, tid),
                ) && !ws.project_dir.trim().is_empty()
                {
                    match self.parse_workspace_ignored_paths(&ws.ignored_paths_json) {
                        Ok(ignored) => Some((PathBuf::from(&ws.project_dir), ignored, ticket)),
                        Err(e) => {
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "skipping symbol index sync: corrupt workspace ignored_paths_json",
                                    "workspace_id": workspace_id,
                                    "error": e.message,
                                })
                            );
                            None
                        }
                    }
                } else {
                    None
                }
            };
            if let Some((proj_dir, ignored, ticket)) = sync_target {
                if let Err(e) =
                    self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)
                {
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "non-blocking symbol index sync failed before rename preview",
                            "workspace_id": workspace_id,
                            "error": e.message,
                        })
                    );
                }
                let conn = mcp_studio_core::lock(&self.db);
                let manifest_paths: std::collections::BTreeSet<String> =
                    repo::parse_ticket_files(&ticket.files_json)
                        .into_iter()
                        .map(|f| f.path)
                        .collect();
                let mut out_of_manifest: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                if let Ok(refs) = mcp_studio_storage::symbol_index::find_references(
                    conn.conn(),
                    workspace_id,
                    &lock_sym,
                    None,
                ) {
                    for r in refs {
                        if r.path != rel_path && !manifest_paths.contains(&r.path) {
                            out_of_manifest.insert(r.path);
                        }
                    }
                }
                if !out_of_manifest.is_empty()
                    && let Some(obj) = resp.as_object_mut()
                {
                    let files: Vec<String> = out_of_manifest.into_iter().collect();
                    obj.insert(
                        "cross_file_warnings".to_string(),
                        json!({
                            "out_of_manifest_files": files,
                            "message": "Indexed references exist in files outside this ticket's manifest; run symbol.rename(preview=true) to inspect full cross-file impact."
                        }),
                    );
                }
            }
        }
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    /// Declarative tree-sitter AST codemod (`symbol.transform`, `AUD-16`).
    ///
    /// - `preview: true`: dry-run on `path` (or all matching workspace files) with
    ///   `check_syntax_in` preflight and ticket manifest coverage checks.
    /// - `preview: false` (default): writes matched edits into the claimed ticket's
    ///   CoW Virtual Editor buffer (or `branch`), enforcing locks & `D31` bounds.
    pub(super) fn handle_symbol_transform(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        const DEFAULT_MAX_MATCHES: usize = 128;
        const HARD_MAX_MATCHES: usize = 256;

        let query_src = args
            .get("query")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "query is required"))?;
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "replacement is required"))?;
        let target_capture = args
            .get("target_capture")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let max_matches = args
            .get("max_matches")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, HARD_MAX_MATCHES))
            .unwrap_or(DEFAULT_MAX_MATCHES);
        let preview = args
            .get("preview")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let compiled_where = compile_capture_where_predicates(args.get("where"))?;

        if preview {
            return self.preview_symbol_transform(
                workspace_id,
                args,
                SymbolTransformPreviewSpec {
                    query_src,
                    replacement,
                    target_capture,
                    compiled_where: &compiled_where,
                    max_matches,
                },
                now,
            );
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            "",
            now,
        )?;

        let (matches, edit_count, patch_bytes, target_bytes) = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.apply_ast_transform(
                workspace_id,
                tid,
                branch,
                rel_path,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(&compiled_where, caps),
                max_matches,
                now,
            )
            .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
        };

        if !matches.is_empty() {
            {
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::commands::invalidate_ticket_verifications(
                    conn.conn(),
                    workspace_id,
                    tid,
                )
                .map_err(|e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", e.to_string())
                })?;
            }
            self.record_ws_metric(workspace_id, |m| {
                m.patch_ops = m.patch_ops.saturating_add(1);
                m.total_patch_bytes = m.total_patch_bytes.saturating_add(patch_bytes as u64);
                m.total_target_file_bytes = m
                    .total_target_file_bytes
                    .saturating_add(target_bytes as u64);
            });
        }

        let matches_json: Vec<Value> = matches
            .iter()
            .map(|m| {
                json!({
                    "start_line": m.start_line,
                    "end_line": m.end_line,
                    "start_byte": m.start_byte,
                    "end_byte": m.end_byte,
                    "original": m.original,
                    "replacement": m.replacement,
                    "captures": m.captures,
                })
            })
            .collect();

        let mut resp = json!({
            "preview": false,
            "ticket_id": tid,
            "path": rel_path,
            "match_count": matches_json.len(),
            "edit_count": edit_count,
            "patch_bytes": patch_bytes,
            "matches": matches_json,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    fn preview_symbol_transform(
        &self,
        workspace_id: &str,
        args: &Value,
        spec: SymbolTransformPreviewSpec<'_>,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let SymbolTransformPreviewSpec {
            query_src,
            replacement,
            target_capture,
            compiled_where,
            max_matches,
        } = spec;
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let lang_filter =
            match args
                .get("language")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(mcp_studio_ast_engine::AstLanguage::parse(raw).ok_or_else(
                    || ToolFailure::new("invalid_params", format!("unsupported language '{raw}'")),
                )?),
                None => None,
            };
        let path_prefix = args
            .get("path_prefix")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, candidate_paths, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            let proj_dir = PathBuf::from(&ws.project_dir);

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }

            let paths: Vec<String> = if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
                vec![p.to_string()]
            } else {
                drop(conn);
                self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;
                let conn = mcp_studio_core::lock(&self.db);
                let mut stmt = conn
                    .conn()
                    .prepare(
                        "SELECT path FROM workspace_symbol_index_files WHERE workspace_id = ?1 ORDER BY path ASC",
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rows = stmt
                    .query_map(params![workspace_id], |r| r.get::<_, String>(0))
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let mut collected = Vec::new();
                for r in rows {
                    let p = r.map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    if let Some(pref) = path_prefix
                        && !p.starts_with(pref)
                    {
                        continue;
                    }
                    if let Some(want_lang) = lang_filter
                        && mcp_studio_ast_engine::AstLanguage::from_path(&p) != Some(want_lang)
                    {
                        continue;
                    }
                    collected.push(p);
                }
                collected
            };
            (proj_dir, paths, mpaths)
        };

        let mut files_json = Vec::new();
        let mut affected_files = Vec::new();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        let mut total_matches = 0usize;

        for rel_path in &candidate_paths {
            let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(rel_path) else {
                if rel_path_opt.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("unsupported AST language for '{rel_path}'"),
                    ));
                }
                continue;
            };
            let abs = proj_dir.join(rel_path);
            let src = match std::fs::read_to_string(&abs) {
                Ok(s) => s,
                Err(e) => {
                    if rel_path_opt.is_some() {
                        return Err(ToolFailure::new(
                            "not_found",
                            format!("cannot read file '{rel_path}': {e}"),
                        ));
                    }
                    if e.kind() != std::io::ErrorKind::NotFound {
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "skipping unreadable file during symbol transform",
                                "workspace_id": workspace_id,
                                "path": rel_path,
                                "error": e.to_string(),
                            })
                        );
                    }
                    continue;
                }
            };
            let matches = match mcp_studio_ast_engine::ast_transform_in(
                &src,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(compiled_where, caps),
                max_matches,
                lang,
            ) {
                Ok(m) => m,
                Err(e) => {
                    // Single-file or explicit language filter: propagate query error directly.
                    if rel_path_opt.is_some() || lang_filter.is_some() {
                        return Err(ToolFailure::new("ast_error", e.to_string()));
                    }
                    // Multi-language workspace scan: skip grammars where the S-expression node kind doesn't exist.
                    continue;
                }
            };
            if matches.is_empty() && rel_path_opt.is_none() {
                continue;
            }

            let mut preview_src = src.clone();
            let mut rev = matches.clone();
            rev.sort_by_key(|m| std::cmp::Reverse(m.start_byte));
            for m in &rev {
                preview_src.replace_range(m.start_byte..m.end_byte, &m.replacement);
            }
            let preflight_err = mcp_studio_ast_engine::check_syntax_in(&preview_src, lang)
                .err()
                .map(|e| e.to_string());

            let in_manifest = manifest_paths.contains(rel_path);
            if !matches.is_empty() {
                affected_files.push(rel_path.clone());
                if in_manifest {
                    in_manifest_files.push(rel_path.clone());
                } else {
                    out_of_manifest_files.push(rel_path.clone());
                }
                total_matches += matches.len();
            }

            let m_json: Vec<Value> = matches
                .iter()
                .map(|m| {
                    json!({
                        "start_line": m.start_line,
                        "end_line": m.end_line,
                        "start_byte": m.start_byte,
                        "end_byte": m.end_byte,
                        "original": m.original,
                        "replacement": m.replacement,
                        "captures": m.captures,
                    })
                })
                .collect();

            files_json.push(json!({
                "path": rel_path,
                "language": lang.as_str(),
                "match_count": m_json.len(),
                "in_manifest": in_manifest,
                "preflight_ok": preflight_err.is_none(),
                "preflight_error": preflight_err,
                "matches": m_json,
            }));
        }

        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        Ok(json!({
            "preview": true,
            "ticket_id": ticket_id_opt,
            "files_scanned": candidate_paths.len(),
            "total_matches": total_matches,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "files": files_json,
        }))
    }

    pub(super) fn handle_buffer_commit(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;

        // Run janitor tick first so expired virtual sessions move to hold or `pending`.
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let excluded_pending = self.collect_pending_tickets_json(workspace_id);

        let (ticket, proj_dir, symbol_source_mode) = {
            let conn = mcp_studio_core::lock(&self.db);
            let t = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            (t, PathBuf::from(&ws.project_dir), ws.symbol_source)
        };
        if ticket.claim_hold_at.is_some() {
            return Err(ToolFailure::new(
                "claim_on_hold",
                format!(
                    "ticket '{tid}' is on hold after its claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) before committing"
                ),
            ));
        }
        if ticket.state == "pending" {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, tid);
            return Ok(json!({
                "committed": false,
                "ticket_id": tid,
                "excluded_pending": excluded_pending,
            }));
        }
        if !ticket_owned_by(&ticket, agent_id, session_id) {
            return Err(ToolFailure::new(
                "ticket_not_owned",
                format!("ticket '{tid}' is not owned by this session/agent"),
            ));
        }

        // Pause claim timer while preflight/diagnostics and disk commit run (I2-C.3).
        let _claim_pause = super::ClaimPauseGuard::for_ticket(self, workspace_id, tid, now);

        // Optimistic contract-version staleness check (D24).
        {
            let bases: Vec<(String, i64)> = args
                .get("base_versions")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                        .collect()
                })
                .unwrap_or_default();
            let conn = mcp_studio_core::lock(&self.db);
            let stale =
                repo::commit_stale_check(conn.conn(), workspace_id, tid, &bases).map_err(fail)?;
            if !stale.is_empty() {
                return Err(ToolFailure::new(
                    "stale_reference",
                    serde_json::to_string(&json!({
                        "message": "stale reference: re-read latest plan version before committing",
                        "stale": stale,
                    }))
                    .unwrap_or_default(),
                ));
            }
        }

        let auto_format = args
            .get("format")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let run_diag_gate = args
            .get("check_diagnostics")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| symbol_source_mode.eq_ignore_ascii_case("lsp"));
        let skip_syntax_preflight = args
            .get("skip_syntax_preflight")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let diag_resolver = if run_diag_gate {
            let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
                .unwrap_or(mcp_studio_ast_engine::SymbolSourceMode::Auto);
            let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
            Some(
                mcp_studio_ast_engine::CompositeSymbolSource::new(mode, &proj_dir)
                    .with_lsp_allowed(lsp_allowed),
            )
        } else {
            None
        };

        let manifest = repo::parse_ticket_files(&ticket.files_json);
        let committed_entries = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.commit_ticket(
                workspace_id,
                &proj_dir,
                tid,
                &manifest,
                crate::virtual_editor::CommitOptions {
                    auto_format,
                    skip_syntax_preflight,
                    diagnostic_resolver: diag_resolver.as_ref(),
                },
                now,
            )
            .map_err(|e| ToolFailure::new("commit_failed", e))?
        };

        let mut provenance_ids: Vec<i64> = Vec::with_capacity(committed_entries.len());
        {
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, tid) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to release ticket locks after buffer.commit",
                        "workspace_id": workspace_id,
                        "ticket_id": tid,
                        "error": e.to_string(),
                    })
                );
            }
            for entry in &committed_entries {
                match entry {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        before_hash,
                        after_hash,
                        before_content,
                        unified_diff,
                        ..
                    } => {
                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            session_id.or(ticket.mcp_session_id.as_deref()),
                            ticket.selected_model_key.as_deref(),
                            path,
                            "published",
                            before_hash,
                            after_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        let abs = proj_dir.join(path);
                        if let Ok(content) = std::fs::read_to_string(&abs) {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                    }
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        before_content,
                        unified_diff,
                    } => {
                        let empty_hash = mcp_studio_core::editor::diff::sha256_bytes(&[]);
                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            session_id.or(ticket.mcp_session_id.as_deref()),
                            ticket.selected_model_key.as_deref(),
                            path,
                            "deleted",
                            before_hash,
                            &empty_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record delete edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                            conn.conn(),
                            workspace_id,
                            path,
                        ) {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to remove deleted file from symbol index after buffer.commit",
                                    "workspace_id": workspace_id,
                                    "ticket_id": tid,
                                    "path": path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                }
            }
        }

        let (first_path, first_bytes) = committed_entries
            .first()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, bytes, .. } => {
                    (path.clone(), *bytes)
                }
                crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                    (path.clone(), 0)
                }
            })
            .unwrap_or_default();
        let committed_files: Vec<Value> = committed_entries
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                let prov_id = provenance_ids.get(idx).copied();
                match e {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        bytes,
                        before_hash,
                        after_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "published",
                        "path": path,
                        "bytes": bytes,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "after_hash": after_hash,
                        "unified_diff": unified_diff,
                    }),
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "deleted",
                        "path": path,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "unified_diff": unified_diff,
                    }),
                }
            })
            .collect();

        {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::commands::invalidate_ticket_verifications(
                conn.conn(),
                workspace_id,
                tid,
            )
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
            if let Err(e) = mcp_studio_storage::profile::record_workspace_audit_change(
                conn.conn(),
                workspace_id,
                now,
            ) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to record workspace audit change on buffer.commit",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
            }
        }

        // Phase 35 (T-35.2): evaluate cross-workspace contract watchers outside DB lock.
        let watcher_paths: Vec<(String, bool)> = committed_entries
            .iter()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, .. } => {
                    (path.clone(), false)
                }
                crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                    (path.clone(), true)
                }
            })
            .collect();
        let contract_watcher_events = crate::contract_watchers_api::evaluate_provider_commit(
            self,
            workspace_id,
            &proj_dir,
            &watcher_paths,
            now,
        );

        Ok(json!({
            "committed": true,
            "ticket_id": tid,
            "path": first_path,
            "bytes": first_bytes,
            "syntax_preflight_skipped": skip_syntax_preflight,
            "committed_files": committed_files,
            "excluded_pending": excluded_pending,
            "contract_watcher_events": contract_watcher_events.len(),
        }))
    }

    pub(super) fn handle_virtual_merge(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        // Expire overdue virtual sessions to `pending` and freeze them before merging (D28).
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let requested: Vec<String> = args
            .get("ticket_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let candidates: Vec<String> = if requested.is_empty() {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            let mut ids = ve.open_ticket_ids(workspace_id);
            ids.sort();
            ids
        } else {
            requested
        };

        let proj_dir = {
            let conn = mcp_studio_core::lock(&self.db);
            workspace_project_dir(conn.conn(), workspace_id)
                .inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })?
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", "workspace project_dir is not configured")
                })?
        };

        let mut merged = Vec::new();
        let mut excluded_pending = Vec::new();
        let mut errors = Vec::new();

        for tid in candidates {
            let ticket_opt = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::get_ticket(conn.conn(), workspace_id, &tid).map_err(fail)?
            };
            let Some(t) = ticket_opt else {
                continue;
            };
            if t.state == "pending" {
                {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.freeze_ticket(workspace_id, &tid);
                }
                excluded_pending.push(json!({
                    "ticket_id": tid,
                    "reason": if t.pending_reason.is_empty() { "pending" } else { t.pending_reason.as_str() },
                }));
                continue;
            }
            let st_ok = domain::TicketState::parse(&t.state).is_some_and(|s| s.allows_work());
            if !st_ok {
                continue;
            }

            let manifest = repo::parse_ticket_files(&t.files_json);
            let commit_res = {
                let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                ve.commit_ticket(
                    workspace_id,
                    &proj_dir,
                    &tid,
                    &manifest,
                    crate::virtual_editor::CommitOptions::default(),
                    now,
                )
            };
            match commit_res {
                Ok(entries) => {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::commands::invalidate_ticket_verifications(
                        conn.conn(),
                        workspace_id,
                        &tid,
                    )
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new("db_error", e.to_string())
                    })?;
                    if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, &tid) {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "failed to release ticket locks after buffer.merge_pending",
                                "workspace_id": workspace_id,
                                "ticket_id": tid,
                                "error": e.to_string(),
                            })
                        );
                    }
                    for entry in entries {
                        match entry {
                            crate::virtual_editor::CommittedFileEntry::Published {
                                path,
                                bytes,
                                before_hash,
                                after_hash,
                                before_content,
                                unified_diff,
                            } => {
                                let prov_id =
                                    match mcp_studio_storage::edit_provenance::record_entry_with_session(
                                        conn.conn(),
                                        workspace_id,
                                        &tid,
                                        t.owner_agent.as_deref().unwrap_or(""),
                                        t.mcp_session_id.as_deref(),
                                        t.selected_model_key.as_deref(),
                                        &path,
                                        "published",
                                        &before_hash,
                                        &after_hash,
                                        &before_content,
                                        &unified_diff,
                                        now,
                                    ) {
                                        Ok(id) => Some(id),
                                        Err(e) => {
                                            self.metrics
                                                .persist_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                            eprintln!(
                                                "{}",
                                                json!({
                                                    "level": "warn",
                                                    "msg": "failed to record edit_provenance on buffer.merge_pending",
                                                    "workspace_id": workspace_id,
                                                    "ticket_id": tid,
                                                    "path": path,
                                                    "error": e.to_string(),
                                                })
                                            );
                                            None
                                        }
                                    };
                                merged.push(json!({
                                    "ticket_id": tid,
                                    "op": "published",
                                    "path": path,
                                    "bytes": bytes,
                                    "provenance_id": prov_id,
                                    "unified_diff": unified_diff,
                                }));
                            }
                            crate::virtual_editor::CommittedFileEntry::Deleted {
                                path,
                                before_hash,
                                before_content,
                                unified_diff,
                            } => {
                                let empty_hash = mcp_studio_core::editor::diff::sha256_bytes(&[]);
                                let prov_id =
                                    match mcp_studio_storage::edit_provenance::record_entry_with_session(
                                        conn.conn(),
                                        workspace_id,
                                        &tid,
                                        t.owner_agent.as_deref().unwrap_or(""),
                                        t.mcp_session_id.as_deref(),
                                        t.selected_model_key.as_deref(),
                                        &path,
                                        "deleted",
                                        &before_hash,
                                        &empty_hash,
                                        &before_content,
                                        &unified_diff,
                                        now,
                                    ) {
                                        Ok(id) => Some(id),
                                        Err(e) => {
                                            self.metrics
                                                .persist_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                            eprintln!(
                                                "{}",
                                                json!({
                                                    "level": "warn",
                                                    "msg": "failed to record delete edit_provenance on buffer.merge_pending",
                                                    "workspace_id": workspace_id,
                                                    "ticket_id": tid,
                                                    "path": path,
                                                    "error": e.to_string(),
                                                })
                                            );
                                            None
                                        }
                                    };
                                merged.push(json!({
                                    "ticket_id": tid,
                                    "op": "deleted",
                                    "path": path,
                                    "provenance_id": prov_id,
                                    "unified_diff": unified_diff,
                                }));
                            }
                        }
                    }
                }
                Err(e) => {
                    errors.push(json!({
                        "ticket_id": tid,
                        "error": e,
                    }));
                }
            }
        }

        // Also include any other workspace tickets currently in `pending` state.
        for extra in self.collect_pending_tickets_json(workspace_id) {
            let extra_id = extra.get("ticket_id").and_then(|v| v.as_str());
            if let Some(eid) = extra_id
                && !excluded_pending
                    .iter()
                    .any(|p| p.get("ticket_id").and_then(|v| v.as_str()) == Some(eid))
            {
                excluded_pending.push(extra);
            }
        }

        Ok(json!({
            "merged": merged,
            "excluded_pending": excluded_pending,
            "errors": errors,
        }))
    }
}
