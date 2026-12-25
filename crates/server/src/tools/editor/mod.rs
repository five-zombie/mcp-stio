//! Virtual editor buffers, CoW branches, edit provenance, AST symbol mutations,
//! `symbol.transform`, atomic commit, and pending merge (`D28`, `D30`, `D31`, `AUD-16`).

use std::path::PathBuf;

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::{
    ToolRuntime, ensure_ticket_lock, fail, path_in_scope, resolve_effective_file_targets,
    ticket_owned_by, verify_ticket_holds_lock,
};

mod buffer_ops;
mod commit;
mod provenance;
mod srp_gate;
mod symbols;

pub(super) use srp_gate::SRP_GUARD_EXEMPT_REJECT_LIMIT;

impl ToolRuntime {
    pub(in crate::tools) fn handle_buffer_open(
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
    pub(super) fn verify_active_virtual_ticket(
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
}
