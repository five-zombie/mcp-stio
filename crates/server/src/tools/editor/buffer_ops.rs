//! Virtual editor buffer patch, preview, CoW branch, and discard handlers.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::super::{ToolRuntime, fail, ticket_owned_by};

impl ToolRuntime {
    pub(in crate::tools) fn handle_buffer_patch(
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
        let srp_hints = self.compute_buffer_srp_hints(workspace_id, tid, branch, &rel_path)?;
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
            "srp_hints": srp_hints,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    pub(in crate::tools) fn handle_buffer_preview(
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

    pub(in crate::tools) fn handle_buffer_branch(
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

    pub(in crate::tools) fn handle_buffer_discard(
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

        // Guard against discarding staged buffers while the ticket is frozen awaiting human
        // commit parity review (`F44` / `T-44.4`).
        {
            let conn = mcp_studio_core::lock(&self.db);
            if let Some(t) = repo::get_ticket(conn.conn(), workspace_id, tid).map_err(fail)?
                && domain::is_pending_parity_review(&t.state, &t.pending_reason)
            {
                return Err(ToolFailure::new(
                    "pending_human_review",
                    format!(
                        "ticket '{tid}' is frozen awaiting human commit parity review; wait for operator decision in the Dashboard before discarding buffers"
                    ),
                )
                .with_data(json!({
                    "ticket_id": tid,
                    "state": t.state,
                    "pending_reason": t.pending_reason,
                    "human_review_required": true,
                })));
            }
        }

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
            self.clear_ticket_srp_reject_count(workspace_id, tid);
            self.clear_ticket_parity_reject_count(workspace_id, tid);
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
}
