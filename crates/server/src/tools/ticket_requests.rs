//! Worker request, Lead review, approval, rejection, and ownership-release MCP tool handlers
//! (`ticket.request`, `ticket.review_request`, `ticket.approve_request`, `ticket.reject_request`,
//! `ticket.release_ownership`; `F22`, `D40`, `FR-18.10`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rusqlite::Connection;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::ticket_refactor;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::{
    ToolDispatchCtx, ToolRuntime, effective_lsp_allowed_conn, fail,
    normalize_ticket_knowledge_refs, validate_bugfix_manifest_targets, workspace_knowledge_dir,
};

const FORBIDDEN_BLOCKED_SCOPE_ARGS: &[&str] = &[
    "blocked_files",
    "parent_files",
    "expand_files",
    "expand_blocked_files",
    "blocked_ticket_files",
];

fn reject_free_form_blocked_scope_args(args: &Value, tool_label: &str) -> Result<(), ToolFailure> {
    for key in FORBIDDEN_BLOCKED_SCOPE_ARGS {
        if args.get(*key).is_some_and(|v| !v.is_null()) {
            return Err(ToolFailure::new(
                "invalid_params",
                format!(
                    "{tool_label} forbids free-form '{key}'; blocked ticket scope expansion is derived strictly from op 'create' targets of the refactor split (AUD-D40-04)"
                ),
            ));
        }
    }
    Ok(())
}

fn serialize_json_field<T: serde::Serialize>(
    value: &T,
    field: &str,
) -> Result<String, ToolFailure> {
    serde_json::to_string(value).map_err(|e| {
        ToolFailure::new(
            "internal_error",
            format!("failed to serialize {field}: {e}"),
        )
    })
}

fn collect_non_empty_refs(arr: &[Value]) -> Vec<String> {
    arr.iter()
        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_request_ticket_type(raw: Option<String>) -> Result<domain::TicketCategory, ToolFailure> {
    match raw
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .as_deref()
    {
        None | Some("bugfix") => Ok(domain::TicketCategory::Bugfix),
        Some("refactor") => Ok(domain::TicketCategory::Refactor),
        Some(_) => Err(ToolFailure::new(
            "invalid_params",
            "ticket.request is restricted to ticket_type='bugfix' or 'refactor'",
        )),
    }
}

struct RequestWorkspaceContext {
    proj_dir: Option<PathBuf>,
    knowledge_dir: String,
    ignored_paths: Vec<String>,
    symbol_source_mode: String,
}

impl ToolRuntime {
    pub(super) fn dispatch_ticket_request_tool(
        &self,
        conn: &Connection,
        tool: &str,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        match tool {
            "ticket.request" => self.handle_ticket_request(conn, ctx),
            "ticket.review_request" => self.handle_ticket_review_request(conn, ctx),
            "ticket.approve_request" => self.handle_ticket_approve_request(conn, ctx),
            "ticket.reject_request" => self.handle_ticket_reject_request(conn, ctx),
            "ticket.release_ownership" => self.handle_ticket_release_ownership(conn, ctx),
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }

    fn load_request_workspace_context(
        &self,
        conn: &Connection,
        workspace_id: &str,
        knowledge_dir_override: Option<String>,
    ) -> Result<RequestWorkspaceContext, ToolFailure> {
        let ws_info = mcp_studio_storage::workspaces::get(conn, workspace_id).map_err(|e| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            ToolFailure::new("db_error", format!("failed to load workspace: {e}"))
        })?;
        let proj_dir = ws_info
            .as_ref()
            .map(|w| w.project_dir.clone())
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from);
        let knowledge_dir = knowledge_dir_override.unwrap_or_else(|| {
            ws_info
                .as_ref()
                .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
                .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string())
        });
        let ignored_paths: Vec<String> = match ws_info.as_ref() {
            Some(w) => self.parse_workspace_ignored_paths(&w.ignored_paths_json)?,
            None => Vec::new(),
        };
        let symbol_source_mode = ws_info
            .as_ref()
            .map(|w| w.symbol_source.clone())
            .unwrap_or_else(|| "auto".to_string());
        Ok(RequestWorkspaceContext {
            proj_dir,
            knowledge_dir,
            ignored_paths,
            symbol_source_mode,
        })
    }

    fn validate_request_targets(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
        ws_ctx: &RequestWorkspaceContext,
        targets: &[domain::FileTarget],
        tool_label: &str,
    ) -> Result<(), ToolFailure> {
        let sym_mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&ws_ctx.symbol_source_mode)
            .unwrap_or_default();
        let lsp_allowed = effective_lsp_allowed_conn(
            conn,
            ctx.workspace_id,
            ctx.session_id,
            sym_mode,
            self.governor.level(),
            ctx.now,
        )
        .inspect_err(|_| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        })?;
        validate_bugfix_manifest_targets(
            ws_ctx.proj_dir.as_deref(),
            &ws_ctx.knowledge_dir,
            targets,
            &ws_ctx.ignored_paths,
            &ws_ctx.symbol_source_mode,
            lsp_allowed,
            &self.trusted_dir_projects,
            tool_label,
        )
    }

    fn handle_ticket_request(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            session_id,
            args,
            now,
            ..
        } = *ctx;
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);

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
        reject_free_form_blocked_scope_args(args, "ticket.request")?;
        let blocked_ticket_id = arg("blocked_ticket_id").filter(|s| !s.trim().is_empty());

        // ticket.request accepts `bugfix` (default) or `refactor` (SRP split, FR-18.10).
        let req_ticket_type = parse_request_ticket_type(arg("ticket_type"))?;
        let urgency = match arg("urgency") {
            None => domain::RequestUrgency::Normal,
            Some(raw) => domain::RequestUrgency::parse(&raw).ok_or_else(|| {
                ToolFailure::new("invalid_params", "urgency must be 'normal' or 'emergency'")
            })?,
        };

        let (_, targets) = domain::parse_and_normalize_manifest(
            Some(req_ticket_type.as_str()),
            args.get("files"),
            args.get("scope"),
        )
        .map_err(|e| match e {
            domain::ManifestError::EmptyFiles => ToolFailure::new("scope_denied", e.to_string()),
            other => ToolFailure::new("invalid_params", other.to_string()),
        })?;

        // AUD-D40-03: emergency/auto-escalated refactor splits must stay within sibling
        // or submodule topology and cannot delete files.
        if req_ticket_type == domain::TicketCategory::Refactor
            && urgency == domain::RequestUrgency::Emergency
        {
            ticket_refactor::validate_emergency_refactor_topology(&targets)
                .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
        }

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

        let raw_refs = args
            .get("knowledge_refs")
            .and_then(|v| v.as_array())
            .map(|arr| collect_non_empty_refs(arr))
            .unwrap_or_default();
        if raw_refs.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                format!(
                    "knowledge_refs is required and must contain at least one {req_kdir}/ file"
                ),
            ));
        }

        let mut planned_blocked_scope_additions: Option<Vec<domain::FileTarget>> = None;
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
                    format!("blocked_ticket_id '{btid}' is not owned by your current session"),
                ));
            }
            // AUD-D40-04: preview deterministic scope additions for ticket A without
            // mutating A.files_json here; the storage layer applies them atomically when the
            // split transitions to `done` with verified applied edits (AUD-D40-06).
            if req_ticket_type == domain::TicketCategory::Refactor {
                let bt_targets = repo::parse_ticket_files_strict(&bt.files_json).map_err(fail)?;
                let (additions, _) =
                    ticket_refactor::derive_blocked_ticket_scope_expansion(&bt_targets, &targets)
                        .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
                planned_blocked_scope_additions = Some(additions);
            }
        }

        let ws_ctx = self.load_request_workspace_context(conn, workspace_id, Some(req_kdir))?;
        let normalized_refs = normalize_ticket_knowledge_refs(
            ws_ctx.proj_dir.as_deref(),
            &ws_ctx.knowledge_dir,
            &raw_refs,
        )?;
        self.validate_request_targets(conn, ctx, &ws_ctx, &targets, "ticket.request")?;

        let knl_json = serialize_json_field(&normalized_refs, "knowledge_refs")?;
        let files_json = serialize_json_field(&targets, "files")?;

        let t = repo::create_ticket_request(
            conn,
            workspace_id,
            &repo::TicketRequestInput {
                title: &title,
                description: &desc,
                ticket_type: req_ticket_type,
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

        let effective_emergency = t.request_urgency == domain::RequestUrgency::Emergency.as_str();
        let downgraded = urgency == domain::RequestUrgency::Emergency && !effective_emergency;
        let downgrade_reason = if downgraded {
            match conn.query_row(
                "SELECT json_extract(metadata_json, '$.reason')
                 FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2
                   AND action = 'ticket.emergency_downgraded_foreign_lock'
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                rusqlite::params![workspace_id, t.id],
                |r| r.get::<_, Option<String>>(0),
            ) {
                Ok(reason) => reason,
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(ToolFailure::new(
                        "db_error",
                        format!("failed to read downgrade audit: {e}"),
                    ));
                }
            }
        } else {
            None
        };

        let mut resp = json!({
            "ticket_id": t.id,
            "ticket_type": t.ticket_type,
            "state": t.state,
            "urgency": t.request_urgency,
            "reason": t.request_reason,
            "evidence": t.request_evidence,
            "created_by_session_id": t.created_by_session_id,
            "blocked_ticket_id": t.blocked_ticket_id,
            "emergency_at": t.emergency_at,
            "review_window_ms": if effective_emergency { Some(domain::EMERGENCY_REVIEW_WINDOW_MS) } else { None },
            "files": targets,
            "knowledge_refs": normalized_refs,
        });
        if downgraded && let Some(obj) = resp.as_object_mut() {
            obj.insert("requested_urgency".to_string(), json!(urgency.as_str()));
            obj.insert(
                "downgraded_from_urgency".to_string(),
                json!(urgency.as_str()),
            );
            if let Some(reason) = downgrade_reason {
                obj.insert("downgrade_reason".to_string(), json!(reason));
            }
        }
        if let (Some(additions), Some(obj)) =
            (planned_blocked_scope_additions, resp.as_object_mut())
        {
            obj.insert(
                "planned_blocked_scope_additions".to_string(),
                json!(additions),
            );
        }
        Ok(resp)
    }

    fn handle_ticket_review_request(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            args,
            now,
            ..
        } = *ctx;
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let resume = args
            .get("resume")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let t = if resume {
            repo::resume_ticket_request_from_review(
                conn,
                workspace_id,
                tid,
                "oauth",
                Some(agent_id),
                now,
            )
        } else {
            repo::start_ticket_request_review(conn, workspace_id, tid, "oauth", Some(agent_id), now)
        }
        .map_err(fail)?;
        Ok(json!({
            "ticket_id": t.id,
            "state": t.state,
            "emergency_at": t.emergency_at,
            "escalation_paused_remaining_ms": t.escalation_paused_remaining_ms,
        }))
    }

    fn handle_ticket_approve_request(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            args,
            now,
            ..
        } = *ctx;
        reject_free_form_blocked_scope_args(args, "ticket.approve_request")?;
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let open_to_others = args
            .get("open_to_others")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let ws_ctx = self.load_request_workspace_context(conn, workspace_id, None)?;

        let updated_files_json = if let Some(fv) = args.get("files").filter(|v| !v.is_null()) {
            let existing = repo::get_ticket(conn, workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            let req_type = existing.ticket_type.as_deref().unwrap_or("bugfix");
            let (_, targets) = domain::parse_and_normalize_manifest(Some(req_type), Some(fv), None)
                .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
            self.validate_request_targets(conn, ctx, &ws_ctx, &targets, "ticket.approve_request")?;
            Some(serialize_json_field(&targets, "files")?)
        } else {
            None
        };

        let updated_refs_json = match args.get("knowledge_refs").filter(|v| !v.is_null()) {
            Some(v) => {
                let arr = v.as_array().ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        format!(
                            "knowledge_refs must be an array of {}/ paths",
                            ws_ctx.knowledge_dir
                        ),
                    )
                })?;
                let raw_refs = collect_non_empty_refs(arr);
                if raw_refs.is_empty() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!(
                            "knowledge_refs must contain at least one {}/ file when provided",
                            ws_ctx.knowledge_dir
                        ),
                    ));
                }
                let normalized = normalize_ticket_knowledge_refs(
                    ws_ctx.proj_dir.as_deref(),
                    &ws_ctx.knowledge_dir,
                    &raw_refs,
                )?;
                Some(serialize_json_field(&normalized, "knowledge_refs")?)
            }
            None => None,
        };

        let t = repo::approve_ticket_request(
            conn,
            workspace_id,
            tid,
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

    fn handle_ticket_reject_request(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            args,
            now,
            ..
        } = *ctx;
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);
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
                repo::verify_ticket_applied_for_targets(conn, workspace_id, src_tid, &req_targets)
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
                        .inspect_err(|_| {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        })
                        .map_err(fail)?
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

    fn handle_ticket_release_ownership(
        &self,
        conn: &Connection,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            args,
            now,
            ..
        } = *ctx;
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let t = repo::release_ticket_ownership(
            conn,
            workspace_id,
            tid,
            reason,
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
}
