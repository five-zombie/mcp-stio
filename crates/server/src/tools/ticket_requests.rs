//! Worker request, Lead review, approval, rejection, and ownership-release MCP tool handlers
//! (`ticket.request`, `ticket.review_request`, `ticket.approve_request`, `ticket.reject_request`,
//! `ticket.release_ownership`; `F22`, `D40`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rusqlite::Connection;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::{
    ToolDispatchCtx, ToolRuntime, effective_lsp_allowed_conn, fail,
    normalize_ticket_knowledge_refs, validate_bugfix_manifest_targets, workspace_knowledge_dir,
};

impl ToolRuntime {
    pub(super) fn dispatch_ticket_request_tool(
        &self,
        conn: &Connection,
        tool: &str,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            session_id,
            args,
            now,
        } = *ctx;
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);
        match tool {
            "ticket.request" => {
                let creator_sid = session_id.ok_or_else(|| {
                    ToolFailure::new(
                        "session_required",
                        "ticket.request requires an active session_id (created_by_session_id)",
                    )
                })?;
                let title = arg("title")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "title is required"))?;
                let reason = arg("reason")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "reason is required and must clearly explain the bug",
                        )
                    })?;
                let desc = arg("description").unwrap_or_default();
                let evidence = arg("evidence").unwrap_or_default();
                let blocked_ticket_id = arg("blocked_ticket_id").filter(|s| !s.trim().is_empty());

                // ticket.request is strictly locked to `bugfix` so workers cannot bypass plan.create.
                if let Some(raw_tt) = arg("ticket_type")
                    && !raw_tt.trim().eq_ignore_ascii_case("bugfix")
                {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        "ticket.request is restricted to ticket_type='bugfix'",
                    ));
                }

                let urgency = match arg("urgency") {
                    None => domain::RequestUrgency::Normal,
                    Some(raw) => domain::RequestUrgency::parse(&raw).ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "urgency must be 'normal' or 'emergency'",
                        )
                    })?,
                };

                let (_, targets) = domain::parse_and_normalize_manifest(
                    Some("bugfix"),
                    args.get("files"),
                    args.get("scope"),
                )
                .map_err(|e| match e {
                    domain::ManifestError::EmptyFiles => {
                        ToolFailure::new("scope_denied", e.to_string())
                    }
                    other => ToolFailure::new("invalid_params", other.to_string()),
                })?;

                let req_kdir = workspace_knowledge_dir(conn, workspace_id).inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })?;
                for target in &targets {
                    if crate::virtual_editor::is_knowledges_path_in(&target.path, &req_kdir) {
                        return Err(ToolFailure::new(
                            "scope_denied",
                            format!("ticket.request files cannot include {req_kdir}/"),
                        ));
                    }
                }

                let raw_refs: Vec<String> = args
                    .get("knowledge_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                if raw_refs.is_empty() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!(
                            "knowledge_refs is required and must contain at least one {req_kdir}/ file"
                        ),
                    ));
                }

                if let Some(ref btid) = blocked_ticket_id {
                    let bt = repo::get_ticket(conn, workspace_id, btid)
                        .map_err(fail)?
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("blocked_ticket_id '{btid}' not found in workspace"),
                            )
                        })?;
                    if bt.mcp_session_id.as_deref() != Some(creator_sid) {
                        return Err(ToolFailure::new(
                            "ticket_not_owned",
                            format!(
                                "blocked_ticket_id '{btid}' is not owned by your current session"
                            ),
                        ));
                    }
                }

                let ws_info =
                    mcp_studio_storage::workspaces::get(conn, workspace_id).map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new("db_error", format!("failed to load workspace: {e}"))
                    })?;
                let proj_dir = ws_info
                    .as_ref()
                    .map(|w| w.project_dir.clone())
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
                let ignored_paths: Vec<String> = match ws_info.as_ref() {
                    Some(w) => self.parse_workspace_ignored_paths(&w.ignored_paths_json)?,
                    None => Vec::new(),
                };
                let symbol_source_mode = ws_info
                    .as_ref()
                    .map(|w| w.symbol_source.clone())
                    .unwrap_or_else(|| "auto".to_string());

                let normalized_refs =
                    normalize_ticket_knowledge_refs(proj_dir.as_deref(), &req_kdir, &raw_refs)?;

                let req_sym_mode =
                    mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
                        .unwrap_or_default();
                let req_lsp_allowed = effective_lsp_allowed_conn(
                    conn,
                    workspace_id,
                    session_id,
                    req_sym_mode,
                    self.governor.level(),
                    now,
                )
                .inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })?;
                validate_bugfix_manifest_targets(
                    proj_dir.as_deref(),
                    &req_kdir,
                    &targets,
                    &ignored_paths,
                    &symbol_source_mode,
                    req_lsp_allowed,
                    &self.trusted_dir_projects,
                    "ticket.request",
                )?;

                let knl_json =
                    serde_json::to_string(&normalized_refs).unwrap_or_else(|_| "[]".to_string());
                let files_json =
                    serde_json::to_string(&targets).unwrap_or_else(|_| "[]".to_string());

                let t = repo::create_ticket_request(
                    conn,
                    workspace_id,
                    &repo::TicketRequestInput {
                        title: &title,
                        description: &desc,
                        reason: &reason,
                        evidence: &evidence,
                        urgency,
                        creator_session_id: creator_sid,
                        blocked_ticket_id: blocked_ticket_id.as_deref(),
                        files_json: &files_json,
                        knowledge_refs_json: &knl_json,
                    },
                    now,
                )
                .map_err(fail)?;

                Ok(json!({
                    "ticket_id": t.id,
                    "ticket_type": t.ticket_type,
                    "state": t.state,
                    "urgency": t.request_urgency,
                    "reason": t.request_reason,
                    "evidence": t.request_evidence,
                    "created_by_session_id": t.created_by_session_id,
                    "blocked_ticket_id": t.blocked_ticket_id,
                    "emergency_at": t.emergency_at,
                    "review_window_ms": if urgency == domain::RequestUrgency::Emergency { Some(domain::EMERGENCY_REVIEW_WINDOW_MS) } else { None },
                    "files": targets,
                    "knowledge_refs": normalized_refs,
                }))
            }
            "ticket.review_request" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let resume = args
                    .get("resume")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let t = if resume {
                    repo::resume_ticket_request_from_review(
                        conn,
                        workspace_id,
                        &tid,
                        "oauth",
                        Some(agent_id),
                        now,
                    )
                } else {
                    repo::start_ticket_request_review(
                        conn,
                        workspace_id,
                        &tid,
                        "oauth",
                        Some(agent_id),
                        now,
                    )
                }
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "emergency_at": t.emergency_at,
                    "escalation_paused_remaining_ms": t.escalation_paused_remaining_ms,
                }))
            }
            "ticket.approve_request" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let open_to_others = args
                    .get("open_to_others")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let ws_info =
                    mcp_studio_storage::workspaces::get(conn, workspace_id).map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new("db_error", format!("failed to load workspace: {e}"))
                    })?;
                let proj_dir = ws_info
                    .as_ref()
                    .map(|w| w.project_dir.clone())
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
                let approve_kdir = ws_info
                    .as_ref()
                    .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
                    .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string());
                let updated_files_json =
                    if let Some(fv) = args.get("files").filter(|v| !v.is_null()) {
                        let (_, targets) =
                            domain::parse_and_normalize_manifest(Some("bugfix"), Some(fv), None)
                                .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
                        let ignored_paths: Vec<String> = match ws_info.as_ref() {
                            Some(w) => self.parse_workspace_ignored_paths(&w.ignored_paths_json)?,
                            None => Vec::new(),
                        };
                        let symbol_source_mode = ws_info
                            .as_ref()
                            .map(|w| w.symbol_source.clone())
                            .unwrap_or_else(|| "auto".to_string());
                        let approve_sym_mode =
                            mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
                                .unwrap_or_default();
                        let approve_lsp_allowed = effective_lsp_allowed_conn(
                            conn,
                            workspace_id,
                            session_id,
                            approve_sym_mode,
                            self.governor.level(),
                            now,
                        )
                        .inspect_err(|_| {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        })?;
                        validate_bugfix_manifest_targets(
                            proj_dir.as_deref(),
                            &approve_kdir,
                            &targets,
                            &ignored_paths,
                            &symbol_source_mode,
                            approve_lsp_allowed,
                            &self.trusted_dir_projects,
                            "ticket.approve_request",
                        )?;
                        Some(serde_json::to_string(&targets).unwrap_or_else(|_| "[]".to_string()))
                    } else {
                        None
                    };
                let updated_refs_json = match args.get("knowledge_refs").filter(|v| !v.is_null()) {
                    Some(v) => {
                        let arr = v.as_array().ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("knowledge_refs must be an array of {approve_kdir}/ paths"),
                            )
                        })?;
                        let raw_refs: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect();
                        if raw_refs.is_empty() {
                            return Err(ToolFailure::new(
                                "invalid_params",
                                format!(
                                    "knowledge_refs must contain at least one {approve_kdir}/ file when provided"
                                ),
                            ));
                        }
                        let normalized = normalize_ticket_knowledge_refs(
                            proj_dir.as_deref(),
                            &approve_kdir,
                            &raw_refs,
                        )?;
                        Some(
                            serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".to_string()),
                        )
                    }
                    None => None,
                };
                let t = repo::approve_ticket_request(
                    conn,
                    workspace_id,
                    &tid,
                    open_to_others,
                    updated_files_json.as_deref(),
                    updated_refs_json.as_deref(),
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "open_to_others": open_to_others,
                    "created_by_session_id": t.created_by_session_id,
                }))
            }
            "ticket.reject_request" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let reason = arg("reason")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "reason is required"))?;
                if reason.to_ascii_lowercase().contains("duplicate_resolved") {
                    let req_t = repo::get_ticket(conn, workspace_id, &tid)
                        .map_err(fail)?
                        .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                    let req_targets = repo::parse_ticket_files(&req_t.files_json);
                    let dup_source = arg("duplicate_of_ticket_id");
                    let verified = if let Some(ref src_tid) = dup_source {
                        repo::verify_ticket_applied_for_targets(
                            conn,
                            workspace_id,
                            src_tid,
                            &req_targets,
                        )
                        .map_err(fail)?
                    } else {
                        let done_tickets =
                            repo::list_tickets(conn, workspace_id, Some("done")).map_err(fail)?;
                        let mut any_verified = false;
                        for dt in done_tickets {
                            if dt.id != tid
                                && repo::verify_ticket_applied_for_targets(
                                    conn,
                                    workspace_id,
                                    &dt.id,
                                    &req_targets,
                                )
                                .unwrap_or(false)
                            {
                                any_verified = true;
                                break;
                            }
                        }
                        any_verified
                    };
                    if !verified {
                        return Err(ToolFailure::new(
                            "duplicate_not_applied",
                            "cannot reject as duplicate_resolved: no verified applied edit_provenance and disk file match found for the requested targets",
                        ));
                    }
                }
                let t = repo::reject_ticket_request(
                    conn,
                    workspace_id,
                    &tid,
                    &reason,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "reason": reason,
                }))
            }
            "ticket.release_ownership" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let reason = arg("reason").unwrap_or_default();
                let t = repo::release_ticket_ownership(
                    conn,
                    workspace_id,
                    &tid,
                    &reason,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "created_by_session_id": t.created_by_session_id,
                }))
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }
}
