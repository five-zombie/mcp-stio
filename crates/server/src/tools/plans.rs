//! Plan CRUD, D32 readiness gate validation (`plan.validate`), and atomic
//! batch promotion (`plan.promote`, D32 / T-12.4 & T-12.5).

use std::path::PathBuf;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::{ToolRuntime, fail};

impl ToolRuntime {
    /// Run full D32 readiness gate validation for a Plan (structure, DAG, knowledge_refs,
    /// and cross-ticket D31 manifest dry-run in topological creation order).
    #[allow(clippy::type_complexity)]
    pub(super) fn validate_plan_readiness(
        &self,
        conn: &rusqlite::Connection,
        workspace_id: &str,
        session_id: Option<&str>,
        plan: &mcp_studio_storage::plans::Plan,
        now: i64,
    ) -> Result<
        (
            Vec<mcp_studio_core::plans::DraftTicketSpec>,
            Vec<String>,
            Vec<mcp_studio_core::plans::PlanValidationIssue>,
        ),
        ToolFailure,
    > {
        use mcp_studio_core::plans::{PlanValidationIssue, validate_plan_structure};
        let milestones = mcp_studio_storage::plans::parse_milestones(&plan.milestones_json)
            .map_err(|e| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
        let raw_drafts = mcp_studio_storage::plans::parse_draft_tickets(&plan.draft_tickets_json)
            .map_err(|e| {
            self.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            ToolFailure::new("db_error", e.to_string())
        })?;
        let plan_krefs: Vec<String> =
            serde_json::from_str(&plan.knowledge_refs_json).map_err(|e| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ToolFailure::new("db_error", format!("corrupt plan knowledge_refs_json: {e}"))
            })?;

        let (norm_drafts, topo_order) =
            match validate_plan_structure(&plan.title, &plan.goal, &milestones, &raw_drafts) {
                Ok(v) => v,
                Err(issues) => return Ok((Vec::new(), plan_krefs, issues)),
            };

        let mut issues: Vec<PlanValidationIssue> = Vec::new();
        let ws_info = self.load_workspace_required(conn, workspace_id, "for plan validation")?;
        let proj_dir =
            (!ws_info.project_dir.trim().is_empty()).then(|| PathBuf::from(&ws_info.project_dir));
        let ignored_paths = self.parse_workspace_ignored_paths(&ws_info.ignored_paths_json)?;
        let symbol_source_mode = ws_info.symbol_source;
        let plan_kdir = crate::knowledges::effective_knowledge_dir(&ws_info.knowledge_dir);
        let plan_kdir_prefix = format!("{plan_kdir}/");

        // 1. Validate plan-level `knowledge_refs` (>= 1 valid `<knowledge_dir>/` doc).
        let mut normalized_plan_krefs = Vec::new();
        if plan_krefs.is_empty() {
            issues.push(PlanValidationIssue::plan(
                "missing_knowledge_refs",
                format!("plan must declare at least one valid {plan_kdir}/ file in knowledge_refs"),
            ));
        } else {
            for r in &plan_krefs {
                if let Some(ref dir) = proj_dir {
                    match crate::knowledges::validate_ticket_knowledge_ref_in(dir, &plan_kdir, r) {
                        Ok((norm, _)) => normalized_plan_krefs.push(norm),
                        Err(e) => {
                            issues.push(PlanValidationIssue::plan("invalid_knowledge_ref", e))
                        }
                    }
                } else if r.starts_with(&plan_kdir_prefix)
                    && !r.contains("..")
                    && !r.contains('\0')
                    && !r.contains('\\')
                    && !r.contains(".knl-data")
                {
                    normalized_plan_krefs.push(r.clone());
                } else {
                    issues.push(PlanValidationIssue::plan(
                        "invalid_knowledge_ref",
                        format!("invalid knowledge_ref '{r}'"),
                    ));
                }
            }
        }

        // 2. Validate draft tickets in topological order, tracking simulated created files.
        let mut ordered_drafts = Vec::with_capacity(topo_order.len());
        let mut simulated_created: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let enforce_trusted = !self.trusted_dir_projects.is_empty();
        let mode =
            mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode).unwrap_or_default();
        let lsp_allowed = super::effective_lsp_allowed_conn(
            conn,
            workspace_id,
            session_id,
            mode,
            self.governor.level(),
            now,
        )
        .inspect_err(|_| {
            self.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })?;
        use mcp_studio_ast_engine::SymbolSource;

        for idx in topo_order {
            let mut dt = norm_drafts[idx].clone();

            // Validate ticket-level knowledge_refs (if explicitly provided).
            if !dt.knowledge_refs.is_empty() {
                let mut norm_tk_krefs = Vec::new();
                for r in &dt.knowledge_refs {
                    if let Some(ref dir) = proj_dir {
                        match crate::knowledges::validate_ticket_knowledge_ref_in(
                            dir, &plan_kdir, r,
                        ) {
                            Ok((norm, _)) => norm_tk_krefs.push(norm),
                            Err(e) => issues.push(PlanValidationIssue::ticket(
                                &dt.ref_key,
                                "invalid_knowledge_ref",
                                e,
                            )),
                        }
                    } else if r.starts_with(&plan_kdir_prefix)
                        && !r.contains("..")
                        && !r.contains('\0')
                        && !r.contains('\\')
                        && !r.contains(".knl-data")
                    {
                        norm_tk_krefs.push(r.clone());
                    } else {
                        issues.push(PlanValidationIssue::ticket(
                            &dt.ref_key,
                            "invalid_knowledge_ref",
                            format!("invalid knowledge_ref '{r}'"),
                        ));
                    }
                }
                dt.knowledge_refs = norm_tk_krefs;
            }

            // Collect files created by external `depends_on_tickets`.
            let mut ext_created = std::collections::HashSet::new();
            for ext_tid in &dt.depends_on_tickets {
                match repo::get_ticket(conn, workspace_id, ext_tid).map_err(fail)? {
                    Some(dep_t) => {
                        for df in repo::parse_ticket_files(&dep_t.files_json) {
                            if df.op == domain::FileOp::Create {
                                ext_created.insert(df.path);
                            }
                        }
                    }
                    None => {
                        issues.push(PlanValidationIssue::ticket(
                            &dt.ref_key,
                            "unknown_external_dependency",
                            format!("depends_on_tickets '{ext_tid}' not found in workspace"),
                        ));
                    }
                }
            }

            let manifest_paths = domain::scope_paths_from_manifest(&dt.files);
            for target in &dt.files {
                if crate::virtual_editor::is_knowledges_path_in(&target.path, &plan_kdir) {
                    issues.push(PlanValidationIssue::ticket(
                        &dt.ref_key,
                        "scope_denied",
                        format!("target '{}' cannot point inside {plan_kdir}/", target.path),
                    ));
                    continue;
                }

                if target.op == domain::FileOp::Create
                    && let Some(prev_key) = simulated_created.get(&target.path)
                {
                    issues.push(PlanValidationIssue::ticket(
                        &dt.ref_key,
                        "duplicate_file_create",
                        format!(
                            "file '{}' is already created by earlier draft ticket '{prev_key}' in this plan",
                            target.path
                        ),
                    ));
                    continue;
                }

                if let Some(ref dir) = proj_dir {
                    let safe_abs = match mcp_studio_core::policy::resolve_safe_path(
                        dir,
                        &target.path,
                        &ignored_paths,
                        enforce_trusted,
                        &self.trusted_dir_projects,
                    ) {
                        Ok(p) => p,
                        Err(e) => {
                            issues.push(PlanValidationIssue::ticket(
                                &dt.ref_key,
                                "scope_denied",
                                e.to_string(),
                            ));
                            continue;
                        }
                    };

                    match target.op {
                        domain::FileOp::Create => {
                            if safe_abs.exists() {
                                issues.push(PlanValidationIssue::ticket(
                                    &dt.ref_key,
                                    "file_already_exists",
                                    format!(
                                        "cannot create '{}': file already exists on disk",
                                        target.path
                                    ),
                                ));
                            } else {
                                simulated_created.insert(target.path.clone(), dt.ref_key.clone());
                            }
                        }
                        domain::FileOp::Update | domain::FileOp::Delete => {
                            let created_earlier = simulated_created.contains_key(&target.path)
                                || ext_created.contains(&target.path);
                            if !safe_abs.exists() {
                                if created_earlier {
                                    continue;
                                }
                                issues.push(PlanValidationIssue::ticket(
                                    &dt.ref_key,
                                    "file_not_found",
                                    format!(
                                        "target file '{}' does not exist on disk and is not created by an upstream ticket",
                                        target.path
                                    ),
                                ));
                                continue;
                            }
                            if let Some(ref sym) = target.symbol {
                                match std::fs::read_to_string(&safe_abs) {
                                    Ok(src) => {
                                        let resolver = super::manifest_symbol_resolver(
                                            mode,
                                            dir,
                                            &target.path,
                                            lsp_allowed,
                                        );
                                        match resolver.find_definition(&src, sym) {
                                            Ok(Some(_)) => {}
                                            Ok(None) => issues.push(PlanValidationIssue::ticket(
                                                &dt.ref_key,
                                                "symbol_not_found",
                                                format!(
                                                    "symbol '{}' not found in '{}'",
                                                    sym, target.path
                                                ),
                                            )),
                                            Err(e) => issues.push(PlanValidationIssue::ticket(
                                                &dt.ref_key,
                                                "ast_error",
                                                e.to_string(),
                                            )),
                                        }
                                    }
                                    Err(e) => issues.push(PlanValidationIssue::ticket(
                                        &dt.ref_key,
                                        "io_error",
                                        format!("failed to read '{}': {e}", target.path),
                                    )),
                                }
                            } else if target.op == domain::FileOp::Delete {
                                let dangling =
                                    crate::virtual_editor::find_dangling_rust_module_refs(
                                        dir,
                                        &target.path,
                                        &manifest_paths,
                                    );
                                if !dangling.is_empty() {
                                    issues.push(PlanValidationIssue::ticket(
                                        &dt.ref_key,
                                        "dangling_module_refs",
                                        format!(
                                            "cannot delete '{}': active Rust module/import references remain at {}",
                                            target.path,
                                            dangling.join(", ")
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                } else if target.op == domain::FileOp::Create {
                    simulated_created.insert(target.path.clone(), dt.ref_key.clone());
                }
            }

            ordered_drafts.push(dt);
        }

        Ok((ordered_drafts, normalized_plan_krefs, issues))
    }

    /// Plan CRUD, readiness gate validation (`plan.validate`), and atomic batch promotion
    /// (`plan.promote`, D32 / T-12.4 & T-12.5).
    pub(super) fn handle_plan_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        use mcp_studio_core::plans::{DraftTicketSpec, MilestoneSpec, PlanKind};
        use mcp_studio_storage::plans as plan_repo;

        let conn_guard = mcp_studio_core::lock(&self.db);
        let conn = conn_guard.conn();

        match tool {
            "plan.create" => {
                let title = args
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "title is required"))?;
                let goal = args
                    .get("goal")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let kind_str = args
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("sprint");
                let kind = PlanKind::parse(kind_str).ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        "kind must be one of sprint, milestone, epic, or hotfix",
                    )
                })?;

                let knowledge_refs: Vec<String> = args
                    .get("knowledge_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let milestones: Vec<MilestoneSpec> = match args.get("milestones") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|e| {
                        ToolFailure::new("invalid_params", format!("invalid milestones: {e}"))
                    })?,
                    _ => Vec::new(),
                };
                let draft_tickets: Vec<DraftTicketSpec> = match args.get("draft_tickets") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|e| {
                        ToolFailure::new("invalid_params", format!("invalid draft_tickets: {e}"))
                    })?,
                    _ => Vec::new(),
                };

                let krefs_json =
                    serde_json::to_string(&knowledge_refs).unwrap_or_else(|_| "[]".into());
                let ms_json = serde_json::to_string(&milestones).unwrap_or_else(|_| "[]".into());
                let dt_json = serde_json::to_string(&draft_tickets).unwrap_or_else(|_| "[]".into());

                let created = plan_repo::create_plan(
                    conn,
                    workspace_id,
                    &plan_repo::NewPlan {
                        title,
                        goal,
                        kind,
                        knowledge_refs_json: &krefs_json,
                        milestones_json: &ms_json,
                        draft_tickets_json: &dt_json,
                        created_by_agent: Some(agent_id),
                    },
                    now,
                )
                .map_err(|e| ToolFailure::new("plan_error", e.to_string()))?;

                Ok(json!({
                    "plan_id": created.id,
                    "title": created.title,
                    "kind": created.kind,
                    "status": created.status,
                    "milestone_count": milestones.len(),
                    "draft_ticket_count": draft_tickets.len(),
                }))
            }
            "plan.update" => {
                let plan_id = args
                    .get("plan_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "plan_id is required"))?;
                let title = args.get("title").and_then(|v| v.as_str());
                let goal = args.get("goal").and_then(|v| v.as_str());
                let kind = match args.get("kind").and_then(|v| v.as_str()) {
                    Some(raw) => Some(PlanKind::parse(raw).ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "kind must be one of sprint, milestone, epic, or hotfix",
                        )
                    })?),
                    None => None,
                };
                let krefs_json = match args.get("knowledge_refs") {
                    Some(v) if !v.is_null() => {
                        let arr: Vec<String> = serde_json::from_value(v.clone()).map_err(|e| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("invalid knowledge_refs: {e}"),
                            )
                        })?;
                        Some(serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into()))
                    }
                    _ => None,
                };
                let ms_json = match args.get("milestones") {
                    Some(v) if !v.is_null() => {
                        let ms: Vec<MilestoneSpec> =
                            serde_json::from_value(v.clone()).map_err(|e| {
                                ToolFailure::new(
                                    "invalid_params",
                                    format!("invalid milestones: {e}"),
                                )
                            })?;
                        Some(serde_json::to_string(&ms).unwrap_or_else(|_| "[]".into()))
                    }
                    _ => None,
                };
                let dt_json = match args.get("draft_tickets") {
                    Some(v) if !v.is_null() => {
                        let dt: Vec<DraftTicketSpec> =
                            serde_json::from_value(v.clone()).map_err(|e| {
                                ToolFailure::new(
                                    "invalid_params",
                                    format!("invalid draft_tickets: {e}"),
                                )
                            })?;
                        Some(serde_json::to_string(&dt).unwrap_or_else(|_| "[]".into()))
                    }
                    _ => None,
                };

                let updated = plan_repo::update_plan(
                    conn,
                    workspace_id,
                    plan_id,
                    &plan_repo::UpdatePlan {
                        title,
                        goal,
                        kind,
                        knowledge_refs_json: krefs_json.as_deref(),
                        milestones_json: ms_json.as_deref(),
                        draft_tickets_json: dt_json.as_deref(),
                    },
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    plan_repo::PlanError::NotFound => {
                        ToolFailure::new("not_found", "plan not found")
                    }
                    plan_repo::PlanError::NotEditable(st) => ToolFailure::new(
                        "invalid_state",
                        format!("plan in state '{st}' is not editable"),
                    ),
                    other => ToolFailure::new("plan_error", other.to_string()),
                })?;

                Ok(json!({
                    "plan_id": updated.id,
                    "title": updated.title,
                    "kind": updated.kind,
                    "status": updated.status,
                    "updated_at": updated.updated_at,
                }))
            }
            "plan.list" => {
                let status = args
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
                let kind = args
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
                let list = plan_repo::list_plans(conn, workspace_id, status, kind)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let progress_map = plan_repo::plan_progress_by_workspace(conn, workspace_id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let mut out = Vec::with_capacity(list.len());
                for p in &list {
                    let prog = progress_map.get(&p.id).cloned().unwrap_or_default();
                    let drafts =
                        plan_repo::parse_draft_tickets(&p.draft_tickets_json).map_err(|e| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            ToolFailure::new("db_error", e.to_string())
                        })?;
                    out.push(json!({
                        "plan_id": p.id,
                        "title": p.title,
                        "goal": p.goal,
                        "kind": p.kind,
                        "status": p.status,
                        "draft_ticket_count": drafts.len(),
                        "approved": p.approved_at.is_some(),
                        "approved_by": p.approved_by,
                        "progress": {
                            "total": prog.total_tickets,
                            "done": prog.done_tickets,
                            "active": prog.active_tickets,
                            "open": prog.open_tickets,
                        },
                        "created_at": p.created_at,
                        "updated_at": p.updated_at,
                    }));
                }
                Ok(json!({ "plans": out }))
            }
            "plan.read" => {
                let plan_id = args
                    .get("plan_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "plan_id is required"))?;
                let p = plan_repo::get_plan(conn, workspace_id, plan_id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                    .ok_or_else(|| ToolFailure::new("not_found", "plan not found"))?;
                let prog = plan_repo::plan_progress(conn, workspace_id, &p.id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let promoted_tickets = plan_repo::list_plan_tickets(conn, workspace_id, &p.id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                Ok(json!({
                    "plan_id": p.id,
                    "title": p.title,
                    "goal": p.goal,
                    "kind": p.kind,
                    "status": p.status,
                    "knowledge_refs": serde_json::from_str::<Value>(&p.knowledge_refs_json).map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new(
                            "db_error",
                            format!("corrupt plan knowledge_refs_json: {e}"),
                        )
                    })?,
                    "milestones": plan_repo::parse_milestones(&p.milestones_json).map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new("db_error", e.to_string())
                    })?,
                    "draft_tickets": plan_repo::parse_draft_tickets(&p.draft_tickets_json).map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new("db_error", e.to_string())
                    })?,
                    "approved": p.approved_at.is_some(),
                    "approved_by": p.approved_by,
                    "approved_at": p.approved_at,
                    "progress": {
                        "total": prog.total_tickets,
                        "done": prog.done_tickets,
                        "active": prog.active_tickets,
                        "open": prog.open_tickets,
                    },
                    "tickets": promoted_tickets.iter().map(|t| json!({
                        "id": t.id,
                        "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
                        "title": t.title,
                        "ticket_type": t.ticket_type,
                        "state": t.state,
                        "owner": t.owner_agent,
                    })).collect::<Vec<_>>(),
                }))
            }
            "plan.validate" => {
                let plan_id = args
                    .get("plan_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "plan_id is required"))?;
                let p = plan_repo::get_plan(conn, workspace_id, plan_id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                    .ok_or_else(|| ToolFailure::new("not_found", "plan not found"))?;
                let (ordered, _krefs, issues) =
                    self.validate_plan_readiness(conn, workspace_id, session_id, &p, now)?;
                let require_approval = self
                    .load_workspace_required(conn, workspace_id, "for plan approval policy")?
                    .require_plan_approval;
                let valid = issues.is_empty();
                let mut status = p.status.clone();
                if valid && p.status == "draft" {
                    let updated = plan_repo::mark_plan_ready(conn, workspace_id, plan_id, now)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    status = updated.status;
                }
                Ok(json!({
                    "plan_id": p.id,
                    "valid": valid,
                    "status": status,
                    "require_plan_approval": require_approval,
                    "approved": p.approved_at.is_some(),
                    "execution_order": ordered.iter().map(|d| d.ref_key.as_str()).collect::<Vec<_>>(),
                    "issues": issues,
                }))
            }
            "plan.promote" => {
                let plan_id = args
                    .get("plan_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "plan_id is required"))?;
                let p = plan_repo::get_plan(conn, workspace_id, plan_id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                    .ok_or_else(|| ToolFailure::new("not_found", "plan not found"))?;
                let (ordered, norm_krefs, issues) =
                    self.validate_plan_readiness(conn, workspace_id, session_id, &p, now)?;
                if !issues.is_empty() {
                    return Err(ToolFailure::new(
                        "plan_not_ready",
                        serde_json::to_string(&json!({
                            "message": "plan failed readiness gate validation",
                            "issues": issues,
                        }))
                        .unwrap_or_else(|_| "plan failed readiness gate validation".into()),
                    ));
                }
                let require_approval = self
                    .load_workspace_required(conn, workspace_id, "for plan approval policy")?
                    .require_plan_approval;
                let (promoted_plan, tickets) = plan_repo::promote_plan_atomic(
                    conn,
                    workspace_id,
                    plan_id,
                    &ordered,
                    &norm_krefs,
                    require_approval,
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    plan_repo::PlanError::ApprovalRequired => {
                        ToolFailure::new("plan_approval_required", e.to_string())
                    }
                    plan_repo::PlanError::AlreadyPromoted => {
                        ToolFailure::new("plan_already_promoted", e.to_string())
                    }
                    plan_repo::PlanError::NotFound => {
                        ToolFailure::new("not_found", "plan not found")
                    }
                    other => ToolFailure::new("plan_error", other.to_string()),
                })?;

                Ok(json!({
                    "plan_id": promoted_plan.id,
                    "status": promoted_plan.status,
                    "tickets_created": tickets.len(),
                    "tickets": tickets.iter().map(|t| json!({
                        "ref_key": t.ref_key,
                        "ticket_id": t.ticket_id,
                        "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
                        "title": t.title,
                    })).collect::<Vec<_>>(),
                }))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown plan tool")),
        }
    }
}
