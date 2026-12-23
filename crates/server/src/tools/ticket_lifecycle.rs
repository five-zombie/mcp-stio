//! Ticket lifecycle tool handlers (`ticket.*`, `escalate_to_architect`), update, and delete.

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::tickets::TicketError;

use super::{
    ToolDispatchCtx, ToolRuntime, can_ticket_create_conn, effective_lsp_allowed_conn, fail,
    manifest_symbol_resolver, normalize_ticket_knowledge_refs, notice_json, operator_note_json,
    ticket_owned_by, validate_bugfix_manifest_targets, workspace_knowledge_dir,
    workspace_project_dir,
};

impl ToolRuntime {
    pub(super) fn dispatch_ticket_tool(
        &self,
        conn: &rusqlite::Connection,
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
            "ticket.create" => {
                let title = arg("title")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "title is required"))?;
                let desc = arg("description").unwrap_or_default();
                let raw_ticket_type = arg("ticket_type");

                // Phase 11 (D31 / T-11.1-T-11.2): declarative `files` manifest (Array of Objects)
                // with backward-compatible fallback to `scope: ["path"]`.
                let (ticket_type, targets) = domain::parse_and_normalize_manifest(
                    raw_ticket_type.as_deref(),
                    args.get("files"),
                    args.get("scope"),
                )
                .map_err(|e| match e {
                    domain::ManifestError::EmptyFiles => {
                        ToolFailure::new("scope_denied", e.to_string())
                    }
                    other => ToolFailure::new("invalid_params", other.to_string()),
                })?;

                let ws_kdir = workspace_knowledge_dir(conn, workspace_id).inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })?;
                for target in &targets {
                    if crate::virtual_editor::is_knowledges_path_in(&target.path, &ws_kdir) {
                        return Err(ToolFailure::new(
                            "scope_denied",
                            format!(
                                "ticket files cannot include {ws_kdir}/; {ws_kdir}/ is managed exclusively by knowledge.* tools under knowledges:read / knowledges:write"
                            ),
                        ));
                    }
                }

                let expires = args.get("expires_at_ms").and_then(|v| v.as_i64());

                // Phase 9 (D27 / T-9.2): mandatory `knowledge_refs` (>= 1 valid `.knowledges/` file).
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
                            "knowledge_refs is required and must contain at least one {ws_kdir}/ file"
                        ),
                    ));
                }

                // Validate `depends_on` tickets before disk checks so `op: "update"` can
                // reference files created by an upstream `depends_on` ticket (`D31`).
                let deps: Vec<String> = args
                    .get("depends_on")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let mut created_by_deps: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                for dep_id in &deps {
                    let dep_ticket = repo::get_ticket(conn, workspace_id, dep_id)
                        .map_err(fail)?
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("depends_on ticket '{dep_id}' not found in workspace"),
                            )
                        })?;
                    for df in repo::parse_ticket_files(&dep_ticket.files_json) {
                        if df.op == domain::FileOp::Create {
                            created_by_deps.insert(df.path);
                        }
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
                    normalize_ticket_knowledge_refs(proj_dir.as_deref(), &ws_kdir, &raw_refs)?;

                // Validate `files` targets against workspace filesystem & AST `SymbolSource` (D31 / T-11.2).
                if let Some(ref dir) = proj_dir {
                    let enforce_trusted = !self.trusted_dir_projects.is_empty();
                    let manifest_paths = domain::scope_paths_from_manifest(&targets);
                    let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
                        .unwrap_or_default();
                    let lsp_allowed = effective_lsp_allowed_conn(
                        conn,
                        workspace_id,
                        session_id,
                        mode,
                        self.governor.level(),
                        now,
                    )
                    .inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?;
                    use mcp_studio_ast_engine::SymbolSource;

                    for target in &targets {
                        let safe_abs = mcp_studio_core::policy::resolve_safe_path(
                            dir,
                            &target.path,
                            &ignored_paths,
                            enforce_trusted,
                            &self.trusted_dir_projects,
                        )
                        .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

                        match target.op {
                            domain::FileOp::Create => {
                                if safe_abs.exists() {
                                    return Err(ToolFailure::new(
                                        "invalid_params",
                                        format!(
                                            "cannot create '{}': file already exists on disk",
                                            target.path
                                        ),
                                    ));
                                }
                            }
                            domain::FileOp::Update | domain::FileOp::Delete => {
                                if !safe_abs.exists() {
                                    if target.op == domain::FileOp::Update
                                        && created_by_deps.contains(&target.path)
                                    {
                                        continue;
                                    }
                                    return Err(ToolFailure::new(
                                        "invalid_params",
                                        format!(
                                            "target file '{}' does not exist on disk",
                                            target.path
                                        ),
                                    ));
                                }
                                if let Some(ref sym) = target.symbol {
                                    let src = std::fs::read_to_string(&safe_abs).map_err(|e| {
                                        ToolFailure::new(
                                            "io_error",
                                            format!("failed to read '{}': {e}", target.path),
                                        )
                                    })?;
                                    let resolver = manifest_symbol_resolver(
                                        mode,
                                        dir,
                                        &target.path,
                                        lsp_allowed,
                                    );
                                    let found =
                                        resolver.find_definition(&src, sym).map_err(|e| {
                                            ToolFailure::new("ast_error", e.to_string())
                                        })?;
                                    if found.is_none() {
                                        return Err(ToolFailure::new(
                                            "symbol_not_found",
                                            format!(
                                                "symbol '{}' not found in '{}'",
                                                sym, target.path
                                            ),
                                        ));
                                    }
                                } else if target.op == domain::FileOp::Delete {
                                    let dangling =
                                        crate::virtual_editor::find_dangling_rust_module_refs(
                                            dir,
                                            &target.path,
                                            &manifest_paths,
                                        );
                                    if !dangling.is_empty() {
                                        return Err(ToolFailure::new(
                                            "invalid_params",
                                            format!(
                                                "cannot delete '{}': active Rust module/import references remain at {} (include referring files in this ticket or remove references first)",
                                                target.path,
                                                dangling.join(", ")
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }

                // F37 capability requirement metadata (backwards-compatible defaults).
                let effort_estimate = match arg("effort_estimate") {
                    None => mcp_studio_core::capability::EffortEstimate::Xs,
                    Some(raw) => mcp_studio_core::capability::EffortEstimate::parse(&raw)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?,
                };
                let min_context = match args.get("min_context") {
                    None | Some(Value::Null) => 0,
                    Some(v) => v.as_u64().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "min_context must be a non-negative integer",
                        )
                    })?,
                };
                let min_reasoning = match arg("min_reasoning") {
                    None => mcp_studio_core::capability::ReasoningEffort::Low,
                    Some(raw) => mcp_studio_core::capability::ReasoningEffort::parse(&raw)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?,
                };
                let provider_policy = match arg("provider_policy") {
                    None => mcp_studio_core::capability::ProviderPolicy::Any,
                    Some(raw) => mcp_studio_core::capability::ProviderPolicy::parse(&raw)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?,
                };
                let raw_expertise_refs: Vec<String> = args
                    .get("expertise_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let normalized_expertise_refs = if raw_expertise_refs.is_empty() {
                    Vec::new()
                } else {
                    normalize_ticket_knowledge_refs(
                        proj_dir.as_deref(),
                        &ws_kdir,
                        &raw_expertise_refs,
                    )?
                };
                let env_requirements: Vec<String> = args
                    .get("env_requirements")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let completion_proof = arg("completion_proof").unwrap_or_default();
                let min_track_record = match args.get("min_track_record") {
                    None | Some(Value::Null) => 0.0,
                    Some(v) => v.as_f64().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "min_track_record must be a number in 0.0..=1.0",
                        )
                    })?,
                };
                let require_probe = args
                    .get("require_probe")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let probe_id = arg("probe_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if let Some(ref pid) = probe_id {
                    let probe = mcp_studio_storage::probes::get_probe(conn, workspace_id, pid)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("probe_id '{pid}' not found in this workspace"),
                            )
                        })?;
                    if !probe.enabled {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            format!("probe_id '{pid}' is disabled"),
                        ));
                    }
                }
                let requirements = mcp_studio_core::capability::TicketRequirements {
                    effort_estimate,
                    min_context,
                    min_reasoning,
                    provider_policy,
                    expertise_refs: normalized_expertise_refs,
                    env_requirements,
                    completion_proof,
                    min_track_record,
                    require_probe,
                    probe_id,
                }
                .normalized()
                .map_err(|e| ToolFailure::new("invalid_params", e))?;

                let knl_json =
                    serde_json::to_string(&normalized_refs).unwrap_or_else(|_| "[]".to_string());
                let scope_paths = domain::scope_paths_from_manifest(&targets);
                let files_json =
                    serde_json::to_string(&targets).unwrap_or_else(|_| "[]".to_string());

                let t = repo::create_ticket_with_manifest_and_requirements(
                    conn,
                    workspace_id,
                    &title,
                    &desc,
                    ticket_type,
                    &files_json,
                    &knl_json,
                    &requirements,
                    expires,
                    now,
                )
                .map_err(fail)?;

                for dep_id in &deps {
                    repo::add_dependency(conn, workspace_id, &t.id, dep_id).map_err(fail)?;
                }

                Ok(json!({
                    "ticket_id": t.id,
                    "ticket_type": t.ticket_type,
                    "state": t.state,
                    "plan_version": t.plan_version,
                    "files": targets,
                    "scope": scope_paths,
                    "knowledge_refs": normalized_refs,
                    "depends_on": deps,
                    "effort_estimate": t.effort_estimate,
                    "min_context": t.min_context,
                    "min_reasoning": t.min_reasoning,
                    "provider_policy": t.provider_policy,
                    "expertise_refs": requirements.expertise_refs,
                    "env_requirements": requirements.env_requirements,
                    "completion_proof": t.completion_proof,
                    "min_track_record": t.min_track_record,
                    "require_probe": t.require_probe,
                    "probe_id": t.probe_id,
                }))
            }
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
            "ticket.extend_claim" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let extend_ms = args
                    .get("extend_ms")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(domain::MAX_CLAIM_EXTEND_MS);
                let is_lead = can_ticket_create_conn(conn, workspace_id, session_id, now)
                    .inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?;
                let t = repo::extend_ticket_claim(
                    conn,
                    workspace_id,
                    &tid,
                    agent_id,
                    session_id,
                    is_lead,
                    extend_ms,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "claim_expires_at": t.claim_expires_at,
                    "claim_hold_at": t.claim_hold_at,
                    "claim_extended_count": t.claim_extended_count,
                    "max_extend_count": domain::MAX_CLAIM_EXTEND_COUNT,
                    "max_extend_ms": domain::MAX_CLAIM_EXTEND_MS,
                }))
            }
            "ticket.set_priority" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let prio_sid = args
                    .get("priority_session_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let t = repo::set_ticket_priority_session(
                    conn,
                    workspace_id,
                    &tid,
                    prio_sid,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail)?;
                Ok(json!({
                    "ticket_id": t.id,
                    "state": t.state,
                    "priority_session_id": t.priority_session_id,
                }))
            }
            "ticket.release" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let reason = arg("reason").unwrap_or_default();
                if let Some(existing) = repo::get_ticket(conn, workspace_id, &tid).map_err(fail)? {
                    if (existing.owner_agent.is_some() || existing.mcp_session_id.is_some())
                        && !ticket_owned_by(&existing, agent_id, session_id)
                    {
                        return Err(ToolFailure::new(
                            "ticket_not_owned",
                            format!("ticket '{tid}' is owned by another session"),
                        ));
                    }
                    // D40: request/emergency tickets bound to `created_by_session_id` MUST be completed
                    // by their creator unless Lead Planner / Operator calls `ticket.release_ownership`.
                    if let Some(ref creator_sid) = existing.created_by_session_id {
                        return Err(ToolFailure::new(
                            "creator_ownership_locked",
                            format!(
                                "ticket '{tid}' is bound to creator session '{creator_sid}' and must be completed by the creator unless Lead Planner calls ticket.release_ownership"
                            ),
                        ));
                    }
                }
                let t = repo::transition(
                    conn,
                    workspace_id,
                    &tid,
                    domain::TicketState::Open,
                    domain::Actor::Agent,
                    Some(agent_id),
                    &reason,
                    now,
                )
                .map_err(fail)?;
                // Release any active ticket locks held by this ticket (D28).
                repo::release_ticket_locks(conn, workspace_id, &tid).map_err(fail)?;
                Ok(json!({ "ticket_id": t.id, "state": t.state }))
            }
            "ticket.update" => unreachable!("handled prior to db lock"),
            "ticket.list" => {
                let state = arg("state");
                let list =
                    repo::list_tickets(conn, workspace_id, state.as_deref()).map_err(fail)?;
                let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn, workspace_id);
                Ok(json!(
                    list.iter()
                        .map(|t| {
                            let alias = t
                                .mcp_session_id
                                .as_ref()
                                .and_then(|s| aliases.get(s))
                                .cloned();
                            let visible_sid = if t.mcp_session_id.as_deref() == session_id {
                                t.mcp_session_id.clone()
                            } else {
                                None
                            };
                            json!({
                                "id": t.id,
                                "plan_id": t.plan_id,
                                "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
                                "title": t.title,
                                "ticket_type": t.ticket_type,
                                "state": t.state,
                                "owner": t.owner_agent,
                                "mcp_session_id": visible_sid,
                                "session_alias": alias,
                                "created_by_session_id": t.created_by_session_id,
                                "request_urgency": t.request_urgency,
                                "emergency_at": t.emergency_at,
                                "claim_expires_at": t.claim_expires_at,
                                "claim_hold_at": t.claim_hold_at,
                                "claim_extended_count": t.claim_extended_count,
                                "priority_session_id": t.priority_session_id,
                                "effort_estimate": t.effort_estimate,
                                "min_context": t.min_context,
                                "min_reasoning": t.min_reasoning,
                                "provider_policy": t.provider_policy,
                                "expertise_refs": serde_json::from_str::<Value>(&t.expertise_refs_json).unwrap_or(json!([])),
                                "env_requirements": serde_json::from_str::<Value>(&t.env_requirements_json).unwrap_or(json!([])),
                                "completion_proof": t.completion_proof,
                                "min_track_record": t.min_track_record,
                                "selected_model_key": t.selected_model_key,
                                "require_probe": t.require_probe,
                                "probe_id": t.probe_id,
                                "claimed_at": t.claimed_at,
                                "completed_at": t.completed_at,
                                "actual_duration_ms": t.actual_duration_ms,
                                "files": repo::parse_ticket_files(&t.files_json),
                                "plan_version": t.plan_version,
                                "frozen": t.plan_frozen,
                            })
                        })
                        .collect::<Vec<_>>()
                ))
            }
            "ticket.history" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let mut stmt = conn
                    .prepare(
                        "SELECT actor_id, action, metadata_json, created_at FROM audit_log
                         WHERE workspace_id = ?1 AND target_id = ?2 AND action LIKE 'ticket.%'
                         ORDER BY created_at DESC LIMIT 100",
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rows = stmt
                    .query_map(params![workspace_id, tid], |r| {
                        Ok(json!({
                            "actor": r.get::<_, Option<String>>(0)?,
                            "action": r.get::<_, String>(1)?,
                            "meta": r.get::<_, String>(2)?,
                            "at": r.get::<_, i64>(3)?,
                        }))
                    })
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let items: Vec<Value> = rows
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                Ok(json!({ "history": items }))
            }
            "ticket.contract" | "ticket.propose_contract_change" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let symbol = arg("symbol")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let kind = arg("kind").unwrap_or_else(|| "function".into());
                let signature = args
                    .get("signature")
                    .cloned()
                    .unwrap_or(json!({}))
                    .to_string();
                // `ticket.propose_contract_change` is the explicit path (D24 #3):
                // always bumps the version. `ticket.contract` is the implicit path:
                // when `source` is given, the version only bumps when the public AST surface changes.
                let explicit = tool == "ticket.propose_contract_change";
                let contract_lang = arg("language")
                    .as_deref()
                    .and_then(mcp_studio_ast_engine::AstLanguage::parse)
                    .or_else(|| {
                        arg("path")
                            .as_deref()
                            .and_then(mcp_studio_ast_engine::AstLanguage::from_path)
                    })
                    .unwrap_or(mcp_studio_ast_engine::AstLanguage::Rust);
                let public_hash = match arg("source") {
                    Some(src) => {
                        match mcp_studio_ast_engine::public_contract_hash_detail_in(
                            &src,
                            &symbol,
                            contract_lang,
                        )
                        .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?
                        {
                            mcp_studio_ast_engine::ContractHash::Public(h) => Some(h),
                            mcp_studio_ast_engine::ContractHash::NonPublic => None,
                            mcp_studio_ast_engine::ContractHash::NotFound => {
                                return Err(ToolFailure::new(
                                    "symbol_not_found",
                                    format!(
                                        "symbol '{symbol}' not found in source \
                                         (supported kinds: function/struct/enum/trait/module)"
                                    ),
                                ));
                            }
                        }
                    }
                    None => None,
                };

                // Semantic AST gate (D24 #3): internal refactor → no bump,
                // no propagation, no mutation budget consumed.
                if !explicit
                    && let Some(h) = &public_hash
                    && repo::contract_hash_unchanged(conn, workspace_id, &tid, &symbol, h)
                        .map_err(fail)?
                {
                    let existing = repo::get_contract(conn, workspace_id, &tid, &symbol)
                        .map_err(fail)?
                        .ok_or_else(|| ToolFailure::new("not_found", "contract is missing"))?;
                    return Ok(json!({
                        "contract_version": existing.version,
                        "version_bumped": false,
                        "plan_version_propagated": false,
                        "message": "public contract unchanged (internal refactor); version kept",
                    }));
                }

                // Anti-livelock: budget + frozen (D24).
                repo::check_contract_budget(conn, workspace_id, &tid, self.max_contract_mutations)
                    .map_err(fail)?;

                // Upsert the contract + propagation (notice/`unfinished`) in a single
                // transaction (F2c): a failure in between must not bump the
                // version without a notice.
                let write = repo::ContractWrite {
                    symbol: &symbol,
                    kind: &kind,
                    signature_json: &signature,
                    public_hash: public_hash.as_deref().unwrap_or(""),
                };
                let (contract, notified) =
                    repo::commit_contract_change(conn, workspace_id, &tid, &write, now)
                        .map_err(fail)?;

                // Ping-pong breaker (D24).
                let events = repo::recent_contract_mutations(
                    conn,
                    workspace_id,
                    self.ping_pong_window_ms,
                    now,
                )
                .map_err(fail)?;
                if let Some((a, b)) = domain::detect_ping_pong(
                    &events,
                    self.ping_pong_window_ms,
                    self.ping_pong_threshold,
                ) {
                    repo::freeze_ping_pong(conn, workspace_id, &a, &b, now).map_err(fail)?;
                    return Ok(json!({
                        "contract_version": contract.version,
                        "version_bumped": true,
                        "frozen": true,
                        "message": format!("ping-pong detected between {a} and {b}; both are frozen and escalated"),
                    }));
                }

                Ok(
                    json!({ "contract_version": contract.version, "version_bumped": true, "plan_version_propagated": true, "notified": notified }),
                )
            }
            "ticket.ref" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let rt = arg("ref_ticket_id").ok_or_else(|| {
                    ToolFailure::new("invalid_params", "ref_ticket_id is required")
                })?;
                let symbol = arg("symbol")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let note = arg("note").unwrap_or_default();
                repo::add_ref(conn, workspace_id, &tid, &rt, &symbol, &note, now).map_err(fail)?;
                Ok(json!({ "ok": true }))
            }
            "ticket.read" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                // reader = the session/agent's active ticket (first claimed/in_progress/unfinished)
                let reader = repo::list_tickets(conn, workspace_id, None)
                    .map_err(fail)?
                    .into_iter()
                    .find(|t| {
                        ticket_owned_by(t, agent_id, session_id)
                            && domain::TicketState::parse(&t.state)
                                .map(|s| s.allows_work())
                                .unwrap_or(false)
                    })
                    .map(|t| t.id);
                let mut acked = 0;
                if let Some(reader_id) = &reader {
                    acked = repo::ack_by_reading(conn, workspace_id, reader_id, &tid, now)
                        .map_err(fail)?;
                }
                let plan = repo::get_ticket(conn, workspace_id, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn, workspace_id);
                let session_alias = plan
                    .mcp_session_id
                    .as_ref()
                    .and_then(|s| aliases.get(s))
                    .cloned();
                let created_by_alias = plan
                    .created_by_session_id
                    .as_ref()
                    .and_then(|s| aliases.get(s))
                    .cloned();
                let ack_actor = session_id
                    .and_then(|s| aliases.get(s).map(String::as_str))
                    .unwrap_or(agent_id);
                let acked_notes = repo::ack_ticket_notes(conn, workspace_id, &tid, ack_actor, now)
                    .map_err(fail)?;
                let notes = repo::list_ticket_notes(conn, workspace_id, &tid).map_err(fail)?;
                let contracts = repo::list_contracts(conn, workspace_id, &tid).map_err(fail)?;
                let db_stamp = mcp_studio_storage::commands::compute_workspace_tree_stamp(
                    conn,
                    workspace_id,
                    &tid,
                )
                .unwrap_or_default();
                let tree_stamp = format!("{db_stamp}:bclean");
                let verification_gates =
                    mcp_studio_storage::commands::evaluate_ticket_verification_gates(
                        conn,
                        workspace_id,
                        &tid,
                        &tree_stamp,
                    )
                    .unwrap_or_default()
                    .into_iter()
                    .map(|g| {
                        json!({
                            "command_id": g.command_id,
                            "alias": g.alias,
                            "command": g.command,
                            "mode": g.mode,
                            "status": g.status,
                            "verified_ok": g.verified_ok,
                            "stale": g.stale,
                            "exit_code": g.exit_code,
                            "ran_at": g.ran_at,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(json!({
                    "ticket_id": plan.id,
                    "plan_id": plan.plan_id,
                    "milestone": if plan.milestone.is_empty() { None } else { Some(plan.milestone.as_str()) },
                    "title": plan.title,
                    "ticket_type": plan.ticket_type,
                    "state": plan.state,
                    "pending_reason": plan.pending_reason,
                    "owner": plan.owner_agent,
                    "mcp_session_id": if plan.mcp_session_id.as_deref() == session_id { plan.mcp_session_id.clone() } else { None },
                    "session_alias": session_alias,
                    "created_by_session_id": plan.created_by_session_id,
                    "created_by_alias": created_by_alias,
                    "request_urgency": plan.request_urgency,
                    "request_reason": plan.request_reason,
                    "request_evidence": plan.request_evidence,
                    "blocked_ticket_id": plan.blocked_ticket_id,
                    "emergency_at": plan.emergency_at,
                    "plan_version": plan.plan_version,
                    "description": plan.description,
                    "effort_estimate": plan.effort_estimate,
                    "min_context": plan.min_context,
                    "min_reasoning": plan.min_reasoning,
                    "provider_policy": plan.provider_policy,
                    "expertise_refs": serde_json::from_str::<Value>(&plan.expertise_refs_json).unwrap_or(json!([])),
                    "env_requirements": serde_json::from_str::<Value>(&plan.env_requirements_json).unwrap_or(json!([])),
                    "completion_proof": plan.completion_proof,
                    "min_track_record": plan.min_track_record,
                    "selected_model_key": plan.selected_model_key,
                    "require_probe": plan.require_probe,
                    "probe_id": plan.probe_id,
                    "claimed_at": plan.claimed_at,
                    "completed_at": plan.completed_at,
                    "actual_duration_ms": plan.actual_duration_ms,
                    "files": repo::parse_ticket_files(&plan.files_json),
                    "knowledge_refs": serde_json::from_str::<Value>(&plan.knowledge_refs_json).unwrap_or(json!([])),
                    "contracts": contracts.iter().map(|c| json!({
                        "symbol": c.symbol, "kind": c.kind,
                        "signature": serde_json::from_str::<Value>(&c.signature_json).unwrap_or(json!({})),
                        "version": c.version,
                    })).collect::<Vec<_>>(),
                    "notes": notes.iter().map(operator_note_json).collect::<Vec<_>>(),
                    "verification_gates": verification_gates,
                    "acked_notices": acked,
                    "acked_operator_notes": acked_notes,
                }))
            }
            "ticket.notices" => {
                let owned: Vec<String> = repo::list_tickets(conn, workspace_id, None)
                    .map_err(fail)?
                    .into_iter()
                    .filter(|t| ticket_owned_by(t, agent_id, session_id))
                    .map(|t| t.id)
                    .collect();
                let notices = repo::pending_notices(conn, workspace_id, &owned).map_err(fail)?;
                Ok(json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>() }))
            }
            "ticket.freeze" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let reason = arg("reason").unwrap_or_else(|| "manual".into());
                let t = repo::get_ticket(conn, workspace_id, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                repo::audit(
                    conn,
                    "oauth",
                    Some(agent_id),
                    "ticket.freeze",
                    Some(workspace_id),
                    Some("ticket"),
                    Some(&t.id),
                    &json!({ "reason": reason }).to_string(),
                    now,
                )
                .map_err(|e| fail(TicketError::Db(e)))?;
                // freeze via direct SQL (the state machine does not manage frozen)
                conn.execute(
                    "UPDATE tickets SET plan_frozen = 1, plan_frozen_reason = ?1, updated_at = ?2
                     WHERE workspace_id = ?3 AND id = ?4",
                    rusqlite::params![reason, now, workspace_id, t.id],
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                Ok(json!({ "ticket_id": t.id, "frozen": true }))
            }
            "escalate_to_architect" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let summary = arg("summary").unwrap_or_else(|| "(no summary)".into());
                let id = repo::insert_notice_public(
                    conn,
                    workspace_id,
                    &tid,
                    &tid,
                    "",
                    "conflict_escalation",
                    &summary,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({ "notice_id": id, "escalated": true }))
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }

    /// Handle `ticket.claim` outside a persistent `self.db` lock so the `AUD-D40-02`
    /// `dirty_blocked_ticket_buffer` check never nests `self.db` and `self.virtual_editor` locks.
    pub(super) fn handle_ticket_claim(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);
        let tid = arg("ticket_id")
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let model_override = arg("model_override")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Phase 1: check D22 planning-first gate and capture any `blocked_ticket_id` target paths
        // that would be paused for this session, then release `self.db` before touching VE.
        let blocked_check: Option<(String, Vec<String>)> = {
            let conn_guard = mcp_studio_core::lock(&self.db);
            let conn = conn_guard.conn();

            // Planning-first gate (D22 / T-9.2): when another agent already holds an active
            // ticket in this workspace (parallel multi-agent claim), require `.knowledges`
            // planning artifacts on disk if the workspace has a project_dir.
            if let Some(ref dir) = workspace_project_dir(conn, workspace_id).inspect_err(|_| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            })? {
                let ws_kdir = workspace_knowledge_dir(conn, workspace_id).inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })?;
                let other_active = repo::list_tickets(conn, workspace_id, None)
                    .unwrap_or_default()
                    .into_iter()
                    .any(|t| {
                        matches!(t.state.as_str(), "claimed" | "in_progress")
                            && !ticket_owned_by(&t, agent_id, session_id)
                    });
                if other_active && !crate::knowledges::has_planning_artifacts_in(dir, &ws_kdir) {
                    return Err(ToolFailure::new(
                        "planning_gate_blocked",
                        format!(
                            "parallel multi-agent claim requires planning artifacts in {ws_kdir}/ (D22)"
                        ),
                    ));
                }
            }

            if let Some(t) = repo::get_ticket(conn, workspace_id, &tid).map_err(fail)?
                && matches!(t.state.as_str(), "open" | "emergency" | "unfinished")
                && t.active_dispute_id.is_none()
                && t.created_by_session_id
                    .as_deref()
                    .is_none_or(|creator_sid| session_id == Some(creator_sid))
                && t.priority_session_id
                    .as_deref()
                    .is_none_or(|prio_sid| session_id == Some(prio_sid))
                && let Some(blocked_id) = t.blocked_ticket_id
                && let Some(bt) = repo::get_ticket(conn, workspace_id, &blocked_id).map_err(fail)?
                && matches!(bt.state.as_str(), "claimed" | "in_progress")
                && session_id.is_some()
                && bt.mcp_session_id.as_deref() == session_id
            {
                let targets = repo::parse_ticket_files_strict(&t.files_json).map_err(fail)?;
                let paths = targets.into_iter().map(|ft| ft.path).collect();
                Some((blocked_id, paths))
            } else {
                None
            }
        };

        // Phase 2: fail closed if the blocked ticket still holds an open virtual buffer, CoW
        // branch, or on-disk journal on any target file of the ticket being claimed (`AUD-D40-02`).
        if let Some((blocked_id, target_paths)) = blocked_check {
            let dirty_paths = {
                let ve = mcp_studio_core::lock(&self.virtual_editor);
                ve.open_target_buffers_for_ticket(workspace_id, &blocked_id, &target_paths)
                    .map_err(|e| {
                        ToolFailure::new(
                            "dirty_blocked_ticket_buffer",
                            format!(
                                "cannot verify virtual buffer state for blocked ticket '{blocked_id}': {e}"
                            ),
                        )
                    })?
            };
            if !dirty_paths.is_empty() {
                return Err(ToolFailure::new(
                    "dirty_blocked_ticket_buffer",
                    format!(
                        "blocked ticket '{blocked_id}' still holds open virtual buffer/journal on target path(s) [{}]; commit or buffer.discard them before claiming '{tid}'",
                        dirty_paths.join(", ")
                    ),
                )
                .with_data(json!({
                    "blocked_ticket_id": blocked_id,
                    "ticket_id": tid,
                    "dirty_paths": dirty_paths,
                })));
            }
        }

        // Phase 3: execute atomic claim under `self.db` lock.
        let conn_guard = mcp_studio_core::lock(&self.db);
        let conn = conn_guard.conn();
        match repo::try_claim_with_capability(
            conn,
            workspace_id,
            &tid,
            agent_id,
            session_id,
            model_override.as_deref(),
            now,
            None,
        )
        .map_err(|e| match e {
            TicketError::Duplicate(msg) => ToolFailure::new("lock_conflict", msg),
            other @ TicketError::CapabilityRejected { .. } => {
                self.record_ws_metric(workspace_id, |m| {
                    m.claim_capability_rejections += 1;
                });
                fail(other)
            }
            other => fail(other),
        })? {
            Some(outcome) => {
                let t = outcome.ticket;
                let aliases = mcp_studio_storage::mcp_sessions::alias_map(conn, workspace_id);
                let alias = t
                    .mcp_session_id
                    .as_ref()
                    .and_then(|s| aliases.get(s))
                    .cloned();
                let files = repo::parse_ticket_files(&t.files_json);
                Ok(json!({
                    "ticket_id": t.id,
                    "ticket_type": t.ticket_type,
                    "state": t.state,
                    "owner": t.owner_agent,
                    "mcp_session_id": t.mcp_session_id,
                    "session_alias": alias,
                    "claim_expires_at": t.claim_expires_at,
                    "effort_estimate": t.effort_estimate,
                    "provider_policy": t.provider_policy,
                    "selected_model_key": outcome.selected_model_key,
                    "window_behavior": outcome.window_behavior,
                    "derived_tier": outcome.derived_tier.as_str(),
                    "files": files,
                }))
            }
            None => Err(ToolFailure::new(
                "claim_conflict",
                "ticket is already claimed by another session or agent",
            )),
        }
    }

    pub(super) fn handle_ticket_update(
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
            .map(String::from)
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let to = args
            .get("state")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| ToolFailure::new("invalid_params", "state is required"))?;
        let state = domain::TicketState::parse(&to)
            .ok_or_else(|| ToolFailure::new("invalid_params", "unknown state"))?;
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        if state == domain::TicketState::Claimed {
            return Err(ToolFailure::new(
                "invalid_state",
                "use ticket.claim to claim a ticket",
            ));
        }

        let is_lead = {
            let conn = mcp_studio_core::lock(&self.db);
            can_ticket_create_conn(conn.conn(), workspace_id, session_id, now).inspect_err(
                |_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                },
            )?
        };

        // Compute combined virtual-buffer + SQLite tree stamp before locking `self.db` (`T-32.2`).
        let tree_stamp = if state == domain::TicketState::Done {
            Some(self.effective_ticket_tree_stamp(workspace_id, &tid)?)
        } else {
            None
        };

        let conn_guard = mcp_studio_core::lock(&self.db);
        let conn = conn_guard.conn();

        if let Some(existing) = repo::get_ticket(conn, workspace_id, &tid).map_err(fail)? {
            if existing.state == "requested" {
                if state == domain::TicketState::UnderReview && is_lead {
                    let t = repo::start_ticket_request_review(
                        conn,
                        workspace_id,
                        &tid,
                        "oauth",
                        Some(agent_id),
                        now,
                    )
                    .map_err(fail)?;
                    return Ok(json!({
                        "ticket_id": t.id,
                        "state": t.state,
                        "emergency_at": t.emergency_at,
                        "escalation_paused_remaining_ms": t.escalation_paused_remaining_ms,
                    }));
                }
                return Err(ToolFailure::new(
                    "request_review_pending",
                    "requested tickets cannot be transitioned via ticket.update; use ticket.review_request, ticket.approve_request, or ticket.reject_request",
                ));
            }
            if existing.state == "under_review" {
                if state == domain::TicketState::Requested && is_lead {
                    let t = repo::resume_ticket_request_from_review(
                        conn,
                        workspace_id,
                        &tid,
                        "oauth",
                        Some(agent_id),
                        now,
                    )
                    .map_err(fail)?;
                    return Ok(json!({
                        "ticket_id": t.id,
                        "state": t.state,
                        "emergency_at": t.emergency_at,
                    }));
                }
                return Err(ToolFailure::new(
                    "request_review_pending",
                    "under_review tickets cannot be transitioned via ticket.update; use ticket.approve_request or ticket.reject_request",
                ));
            }
            if let Some(ref creator_sid) = existing.created_by_session_id {
                if state == domain::TicketState::Open {
                    return Err(ToolFailure::new(
                        "creator_ownership_locked",
                        format!(
                            "ticket '{tid}' is bound to creator session and must be completed by the creator unless Lead Planner calls ticket.release_ownership"
                        ),
                    ));
                }
                if session_id != Some(creator_sid.as_str()) {
                    return Err(ToolFailure::new(
                        "creator_ownership_locked",
                        format!("ticket '{tid}' is reserved for creator session '{creator_sid}'"),
                    ));
                }
                if state == domain::TicketState::Cancelled {
                    return Err(ToolFailure::new(
                        "creator_ownership_locked",
                        format!(
                            "ticket '{tid}' is bound to creator session and cannot be cancelled via ticket.update without Lead Planner action"
                        ),
                    ));
                }
            }
            if (existing.owner_agent.is_some() || existing.mcp_session_id.is_some())
                && !ticket_owned_by(&existing, agent_id, session_id)
            {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{tid}' is owned by another session"),
                ));
            }
        }

        // Commit (→ review) requires base_versions (D24 optimistic locking).
        if state == domain::TicketState::Review {
            let stale = repo::commit_stale_check(conn, workspace_id, &tid, &[]).map_err(fail)?;
            let bases: Vec<(String, i64)> = args
                .get("base_versions")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                        .collect()
                })
                .unwrap_or_default();
            let stale = if bases.is_empty() && args.get("base_versions").is_none() {
                stale
            } else {
                repo::commit_stale_check(conn, workspace_id, &tid, &bases).map_err(fail)?
            };
            if !stale.is_empty() {
                return Err(ToolFailure::new(
                    "stale_reference",
                    serde_json::to_string(&json!({
                        "message": "stale reference: re-read the latest plan version before committing",
                        "stale": stale,
                    }))
                    .unwrap_or_default(),
                ));
            }
        }

        // T-32.2: Enforce automated verification gates before transitioning to `done`.
        if let Some(ref stamp) = tree_stamp {
            let gates = mcp_studio_storage::commands::evaluate_ticket_verification_gates(
                conn,
                workspace_id,
                &tid,
                stamp,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let failing: Vec<&mcp_studio_storage::commands::TicketVerificationGateStatus> =
                gates.iter().filter(|g| !g.verified_ok).collect();
            if !failing.is_empty() {
                let missing_aliases: Vec<&str> = failing.iter().map(|g| g.alias.as_str()).collect();
                let summary_parts: Vec<String> = failing
                    .iter()
                    .map(|g| format!("{} ({})", g.alias, g.status))
                    .collect();
                let required_commands: Vec<Value> = gates
                    .iter()
                    .map(|g| {
                        json!({
                            "command_id": g.command_id,
                            "alias": g.alias,
                            "command": g.command,
                            "status": g.status,
                            "verified_ok": g.verified_ok,
                            "stale": g.stale,
                            "exit_code": g.exit_code,
                            "ran_at": g.ran_at,
                        })
                    })
                    .collect();
                return Err(ToolFailure::new(
                    "verification_gate_failed",
                    serde_json::to_string(&json!({
                        "code": "verification_gate_failed",
                        "ticket_id": tid,
                        "message": format!(
                            "ticket '{tid}' cannot transition to 'done': required verification commands not satisfied: {}. Run cmd.exec for each required alias and ensure exit_code == 0.",
                            summary_parts.join(", ")
                        ),
                        "missing_aliases": missing_aliases,
                        "required_commands": required_commands,
                    }))
                    .unwrap_or_default(),
                ));
            }
        }

        let t = repo::transition(
            conn,
            workspace_id,
            &tid,
            state,
            domain::Actor::Agent,
            Some(agent_id),
            &reason,
            now,
        )
        .map_err(fail)?;
        if t.state == "done"
            && let Err(e) =
                mcp_studio_storage::profile::record_workspace_audit_change(conn, workspace_id, now)
        {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "{}",
                json!({
                    "level": "warn",
                    "msg": "failed to record workspace audit change on ticket.update(done)",
                    "workspace_id": workspace_id,
                    "error": e.to_string(),
                })
            );
        }
        Ok(json!({ "ticket_id": t.id, "state": t.state }))
    }

    pub(super) fn handle_ticket_delete(
        &self,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("delete_reason_required", "reason is required"))?;

        let (snapshot, proj_dir, knowledge_dir) = {
            let conn = mcp_studio_core::lock(&self.db);
            let t = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            let dir = workspace_project_dir(conn.conn(), workspace_id).inspect_err(|_| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            })?;
            let kdir = workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            })?;
            (t, dir, kdir)
        };

        let final_status = if snapshot.state == "done" {
            "done"
        } else {
            "deleted"
        };
        let actor_label = format!("AI (agent:{agent_id})");
        let updated_files = if let Some(ref dir) = proj_dir {
            crate::knowledges::sync_ticket_delete_to_knowledges_in(
                dir,
                &knowledge_dir,
                &snapshot,
                &actor_label,
                final_status,
                reason,
                now,
            )
            .map_err(|e| ToolFailure::new("knowledge_sync_failed", e))?
        } else {
            Vec::new()
        };

        {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            // Best-effort discard; ticket deletion succeeds even if no virtual buffer was open.
            if let Err(e) = ve.discard_buffer(workspace_id, tid) {
                eprintln!(
                    "{}",
                    json!({ "level": "warn", "msg": "failed to discard virtual buffer on ticket.delete", "workspace_id": workspace_id, "ticket_id": tid, "error": e })
                );
            }
        }

        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::delete_ticket_with_audit(
                conn.conn(),
                workspace_id,
                tid,
                "oauth",
                Some(agent_id),
                reason,
                now,
            )
            .map_err(fail)?;
        }

        Ok(json!({
            "deleted": true,
            "ticket_id": tid,
            "final_status": final_status,
            "actor": actor_label,
            "updated_knowledge_files": updated_files,
        }))
    }
}
