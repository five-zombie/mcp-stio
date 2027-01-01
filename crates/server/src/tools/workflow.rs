//! Guided workflow orientation (`workflow.status`, D32 / D35 / D41)
//! and pending-ticket inspection helpers.

use std::path::PathBuf;

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::capability::{
    ClaimRejectionReason, ClaimWindowBehavior, match_session_to_ticket_with_probe,
};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::reputation::derive_session_tier;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

fn format_window_eta(behavior: ClaimWindowBehavior) -> String {
    match behavior {
        ClaimWindowBehavior::Fixed { window_ms }
        | ClaimWindowBehavior::AutoExtend { window_ms } => {
            let mins = (window_ms / 60_000).max(1);
            format!("{mins} min")
        }
        ClaimWindowBehavior::HoldAndPause {
            window_ms,
            max_extends,
        } => {
            let mins = (window_ms / 60_000).max(1);
            format!("{mins} min segments (up to {max_extends} extends)")
        }
        ClaimWindowBehavior::PlannerAssignedOnly => "planner-assigned".to_string(),
    }
}

fn format_rejection_reasons(reasons: &[ClaimRejectionReason]) -> Vec<String> {
    let mut out = Vec::new();
    for r in reasons {
        match r {
            ClaimRejectionReason::EffortPlannerAssignedOnly { effort } => {
                out.push(format!(
                    "effort '{}' requires planner assignment (priority_session_id)",
                    effort.as_str()
                ));
            }
            ClaimRejectionReason::InsufficientWindow {
                required,
                actual,
                effort,
            } => {
                out.push(format!(
                    "effort '{}' requires window '{}' (session has '{}')",
                    effort.as_str(),
                    required.as_str(),
                    actual.as_str()
                ));
            }
            ClaimRejectionReason::MissingExpertiseRead { paths } => {
                out.push(format!(
                    "read required expertise_refs first: {}",
                    paths.join(", ")
                ));
            }
            ClaimRejectionReason::MissingEnvRequirement { keys } => {
                out.push(format!(
                    "missing required env capabilities: {}",
                    keys.join(", ")
                ));
            }
            ClaimRejectionReason::ManifestRequired {
                min_context,
                min_reasoning,
                provider_policy,
            } => {
                out.push(format!(
                    "declare session model manifest (min_context>={min_context}, min_reasoning>={}, provider_policy={})",
                    min_reasoning.as_str(),
                    provider_policy.as_str()
                ));
            }
            ClaimRejectionReason::OverrideModelNotFound { model_entry_key } => {
                out.push(format!(
                    "override model '{model_entry_key}' not in manifest"
                ));
            }
            ClaimRejectionReason::InsufficientContext {
                model_entry_key,
                required,
                actual,
            } => {
                out.push(format!(
                    "model '{model_entry_key}' context {actual} < required {required}"
                ));
            }
            ClaimRejectionReason::InsufficientReasoning {
                model_entry_key,
                required,
                actual,
            } => {
                out.push(format!(
                    "model '{model_entry_key}' reasoning '{}' < required '{}'",
                    actual.as_str(),
                    required.as_str()
                ));
            }
            ClaimRejectionReason::OnPremRequired {
                model_entry_key, ..
            } => {
                out.push(format!(
                    "model '{model_entry_key}' is not verified on_prem by workspace allowlist"
                ));
            }
            ClaimRejectionReason::InsufficientTrackRecord {
                model_entry_key,
                required,
                actual,
                total_observations,
                is_cold_start,
                is_stale,
            } => {
                let note = if *is_stale {
                    "stale/decayed"
                } else if *is_cold_start {
                    "cold-start"
                } else {
                    "measured"
                };
                out.push(format!(
                    "model '{model_entry_key}' track record {actual:.2} < required {required:.2} ({total_observations} obs, {note})"
                ));
            }
            ClaimRejectionReason::ProbeRequired { reason, .. } => {
                out.push(reason.clone());
            }
            ClaimRejectionReason::NoMatchingModel {
                evaluated,
                model_reasons,
            } => {
                let sub = format_rejection_reasons(model_reasons);
                if sub.is_empty() {
                    out.push(format!(
                        "none of {evaluated} manifest model(s) satisfy ticket requirements"
                    ));
                } else {
                    out.push(format!(
                        "no matching model among {evaluated}: {}",
                        sub.join("; ")
                    ));
                }
            }
        }
    }
    out
}

use super::ToolRuntime;

impl ToolRuntime {
    pub(super) fn collect_pending_tickets_json(&self, workspace_id: &str) -> Vec<Value> {
        let conn = mcp_studio_core::lock(&self.db);
        repo::list_tickets(conn.conn(), workspace_id, Some("pending"))
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                json!({
                    "ticket_id": t.id,
                    "reason": if t.pending_reason.is_empty() { "pending" } else { t.pending_reason.as_str() },
                })
            })
            .collect()
    }

    /// Read-only guided workflow orientation (`workflow.status`, D32 / D35):
    /// inspects `.knowledges/` Tier 1-3 completeness, active Plans, Tickets, and the calling
    /// session's Dashboard delegations (`lead_planner` vs `worker`) so agents know whether
    /// to plan, claim, code, or wait.
    pub(super) fn handle_workflow_status(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
    ) -> Result<Value, ToolFailure> {
        let (
            proj_dir,
            knowledge_dir,
            require_approval,
            plans,
            tickets,
            deps_not_done,
            sess_rec,
            user_profile,
            changes_since_audit,
            deferral,
            profiling_skipped,
            user_profile_skipped,
            cap_policy,
            session_snapshot,
            session_reputations,
            knowledge_reads,
            probe_statuses,
            calibration_samples,
        ) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            let dir = if ws.project_dir.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(&ws.project_dir))
            };
            let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
            let plans =
                mcp_studio_storage::plans::list_plans(conn.conn(), workspace_id, None, None)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let tickets = repo::list_tickets(conn.conn(), workspace_id, None)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let mut blocked_by_dep = std::collections::HashSet::new();
            let mut stmt = conn
                .conn()
                .prepare(
                    "SELECT d.ticket_id
                     FROM ticket_dependencies d
                     JOIN tickets t2 ON t2.workspace_id = d.workspace_id AND t2.id = d.depends_on_id
                     WHERE d.workspace_id = ?1 AND t2.state != 'done'",
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let rows = stmt
                .query_map(params![workspace_id], |r| r.get::<_, String>(0))
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            for row in rows {
                let tid = row.map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                blocked_by_dep.insert(tid);
            }
            let check_now = super::now_ms();
            let sess_rec = match session_id {
                Some(sid) => {
                    mcp_studio_storage::mcp_sessions::get_session(conn.conn(), workspace_id, sid)
                        .map(|opt| opt.filter(|s| s.expires_at > check_now))
                        .map_err(|e| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            ToolFailure::new("db_error", format!("failed to load session: {e}"))
                        })?
                }
                None => None,
            };
            let user_profile =
                mcp_studio_storage::profile::get_user_profile(conn.conn()).map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to load user profile: {e}"))
                })?;
            let wf_db_err = |msg: &str, e: &dyn std::fmt::Display| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ToolFailure::new("db_error", format!("{msg}: {e}"))
            };
            let changes_since_audit =
                mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), workspace_id)
                    .map_err(|e| wf_db_err("failed to load workspace audit changes", &e))?;
            let deferral = mcp_studio_storage::profile::get_workspace_audit_deferral(
                conn.conn(),
                workspace_id,
            )
            .map_err(|e| wf_db_err("failed to load workspace audit deferral", &e))?;
            let profiling_skipped = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                conn.conn(),
                workspace_id,
            )
            .map_err(|e| wf_db_err("failed to load workspace profiling skip state", &e))?;
            let user_profile_skipped =
                mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                    .map_err(|e| wf_db_err("failed to load user profiling skip state", &e))?;
            let cap_policy =
                mcp_studio_storage::capability::get_workspace_policy(conn.conn(), workspace_id)
                    .map_err(|e| wf_db_err("failed to load workspace capability policy", &e))?;
            let session_snapshot = mcp_studio_storage::capability::load_session_snapshot(
                conn.conn(),
                workspace_id,
                session_id,
            )
            .map_err(|e| wf_db_err("failed to load session capability snapshot", &e))?;
            let session_reputations = mcp_studio_storage::reputation::list_session_reputations(
                conn.conn(),
                workspace_id,
                &session_snapshot.models,
            )
            .map_err(|e| wf_db_err("failed to load session reputations", &e))?;
            let knowledge_reads = match session_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(sid) => mcp_studio_storage::capability::list_knowledge_read_paths(
                    conn.conn(),
                    workspace_id,
                    sid,
                )
                .map_err(|e| wf_db_err("failed to load knowledge read paths", &e))?,
                None => std::collections::BTreeSet::new(),
            };
            let rep_policy = cap_policy.reputation_policy();
            let mut probe_statuses = std::collections::HashMap::new();
            for t in &tickets {
                if t.state == "open" && t.require_probe {
                    let req = t.requirements();
                    let ps = mcp_studio_storage::probes::evaluate_probe_gate(
                        conn.conn(),
                        workspace_id,
                        session_id,
                        &req,
                        &session_snapshot.models,
                        &session_reputations,
                        &rep_policy,
                        None,
                        check_now,
                    )
                    .map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new("db_error", format!("failed to evaluate probe gate: {e}"))
                    })?;
                    if let Some(status) = ps {
                        probe_statuses.insert(t.id.clone(), status);
                    }
                }
            }
            // Load historical duration calibration strictly for planner sessions (zero worker/hot-path overhead).
            let is_planner = if session_id.is_some() {
                sess_rec.as_ref().is_some_and(|s| s.ticket_create_delegated)
            } else {
                true
            };
            let calibration_samples = if is_planner {
                Some(
                    mcp_studio_storage::probes::list_calibration_samples(
                        conn.conn(),
                        workspace_id,
                        mcp_studio_core::probes::MAX_CALIBRATION_SAMPLES,
                    )
                    .unwrap_or_default(),
                )
            } else {
                None
            };
            (
                dir,
                kdir,
                ws.require_plan_approval,
                plans,
                tickets,
                blocked_by_dep,
                sess_rec,
                user_profile,
                changes_since_audit,
                deferral,
                profiling_skipped,
                user_profile_skipped,
                cap_policy,
                session_snapshot,
                session_reputations,
                knowledge_reads,
                probe_statuses,
                calibration_samples,
            )
        };

        let can_write_knowledge = if session_id.is_some() {
            sess_rec
                .as_ref()
                .is_some_and(|s| s.knowledge_write_delegated)
        } else {
            true
        };
        let can_manage_tickets = if session_id.is_some() {
            sess_rec.as_ref().is_some_and(|s| s.ticket_create_delegated)
        } else {
            true
        };
        let lsp_exec_delegated = if session_id.is_some() {
            sess_rec.as_ref().is_some_and(|s| s.lsp_exec_delegated)
        } else {
            false
        };
        let role_name = if can_manage_tickets {
            "lead_planner"
        } else {
            "worker"
        };

        let tier_report = match proj_dir.as_deref() {
            Some(d) => Some(
                crate::knowledges::inspect_knowledge_tiers_in(d, &knowledge_dir).map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new(
                        "knowledge_error",
                        format!("failed to inspect knowledge tiers: {e}"),
                    )
                })?,
            ),
            None => None,
        };
        let tier1_ready = tier_report.as_ref().is_some_and(|r| r.tier1_ready);
        let project_profile = match proj_dir.as_deref() {
            Some(d) => {
                crate::knowledges::read_project_profile_in(d, &knowledge_dir).map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new(
                        "profile_error",
                        format!("failed to read project profile: {e}"),
                    )
                })?
            }
            None => None,
        };
        let user_profile_ready = user_profile.is_some();
        let project_profile_ready = project_profile.is_some();
        let is_brownfield = proj_dir
            .as_deref()
            .is_some_and(|d| crate::knowledges::is_brownfield_project_in(d, &knowledge_dir));
        let project_mode = if is_brownfield {
            "brownfield"
        } else {
            "greenfield"
        };
        // Fresh (greenfield): project profiling is MANDATORY; user profiling is optional with explicit confirmation.
        // Existing (brownfield): project profiling is required (study .knowledges/ -> ask permission to read sources -> confirm draft >= 80% confidence) unless explicitly skipped.
        let user_profiling_required =
            !is_brownfield && !user_profile_ready && !user_profile_skipped;
        let project_profiling_required = if is_brownfield {
            !project_profile_ready && !profiling_skipped
        } else {
            !project_profile_ready
        };
        let profiling_required = user_profiling_required || project_profiling_required;
        let audit_deferred = deferral.is_active(changes_since_audit);
        let audit_due = mcp_studio_core::profile::is_audit_due(
            project_profile.as_ref(),
            changes_since_audit,
            deferral.deferred_until_changes,
        );
        let compact_digest = mcp_studio_core::profile::build_compact_constitution_digest(
            user_profile.as_ref(),
            project_profile.as_ref(),
            audit_due,
        );

        let rep_now = super::now_ms();
        let derived_tier = derive_session_tier(
            &session_snapshot.models,
            &session_reputations,
            &cap_policy.reputation_policy(),
            rep_now,
        );
        let mut ready_to_claim = Vec::new();
        let mut tickets_matching_you = Vec::new();
        let mut tickets_above_your_capability = Vec::new();
        let mut my_priority_tickets = Vec::new();
        let mut requested_tickets = Vec::new();
        let mut emergency_tickets = Vec::new();
        let mut in_progress = Vec::new();
        let mut blocked = Vec::new();
        let mut pending = Vec::new();
        let mut my_active_tickets = Vec::new();
        let mut review_or_done_count = 0usize;

        for t in &tickets {
            let req = t.requirements();
            let summary = json!({
                "id": t.id,
                "plan_id": t.plan_id,
                "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
                "title": t.title,
                "ticket_type": t.ticket_type,
                "state": t.state,
                "request_urgency": t.request_urgency,
                "created_by_session_id": t.created_by_session_id,
                "priority_session_id": t.priority_session_id,
                "emergency_at": t.emergency_at,
                "on_hold": t.claim_hold_at.is_some(),
                "claim_hold_at": t.claim_hold_at,
                "claim_extended_count": t.claim_extended_count,
                "effort_estimate": t.effort_estimate,
                "min_context": t.min_context,
                "min_reasoning": t.min_reasoning,
                "provider_policy": t.provider_policy,
                "expertise_refs": req.expertise_refs,
                "env_requirements": req.env_requirements,
                "completion_proof": t.completion_proof,
                "min_track_record": t.min_track_record,
                "selected_model_key": t.selected_model_key,
                "require_probe": t.require_probe,
                "probe_id": t.probe_id,
                "actual_duration_ms": t.actual_duration_ms,
                "files": repo::parse_ticket_files(&t.files_json),
            });
            if let Some(sid) = session_id
                && t.mcp_session_id.as_deref() == Some(sid)
                && matches!(t.state.as_str(), "claimed" | "in_progress" | "unfinished")
            {
                my_active_tickets.push(summary.clone());
            }
            match t.state.as_str() {
                "requested" | "under_review" => {
                    requested_tickets.push(summary);
                }
                "emergency" => {
                    emergency_tickets.push(summary.clone());
                    if session_id.is_some() && t.created_by_session_id.as_deref() == session_id {
                        my_priority_tickets.push(summary);
                    }
                }
                "open" => {
                    if deps_not_done.contains(&t.id) {
                        blocked.push(summary);
                    } else {
                        let steered_to_me = t
                            .priority_session_id
                            .as_deref()
                            .is_some_and(|p| session_id == Some(p));
                        let created_by_me = t
                            .created_by_session_id
                            .as_deref()
                            .is_some_and(|c| session_id == Some(c));
                        let reserved_for_other = (t.priority_session_id.is_some()
                            && !steered_to_me)
                            || (t.priority_session_id.is_none()
                                && t.created_by_session_id.is_some()
                                && !created_by_me);
                        if reserved_for_other {
                            continue;
                        }
                        let mut eff_policy = cap_policy.clone();
                        if t.effort_estimate == "l" && steered_to_me {
                            eff_policy.allow_self_claim_effort_l = true;
                        }
                        let m = match_session_to_ticket_with_probe(
                            &session_snapshot,
                            &req,
                            &eff_policy,
                            &knowledge_reads,
                            None,
                            &session_reputations,
                            probe_statuses.get(&t.id),
                            rep_now,
                        );
                        if m.allowed {
                            let mut matched = summary;
                            if let Some(obj) = matched.as_object_mut() {
                                obj.insert(
                                    "selected_model_key".to_string(),
                                    json!(m.selected_model_key),
                                );
                                obj.insert("window_behavior".to_string(), json!(m.window_behavior));
                                obj.insert(
                                    "eta".to_string(),
                                    json!(format_window_eta(m.window_behavior)),
                                );
                            }
                            if steered_to_me || created_by_me {
                                my_priority_tickets.push(matched.clone());
                            }
                            ready_to_claim.push(matched.clone());
                            tickets_matching_you.push(matched);
                        } else {
                            let mut above = summary;
                            let reasons = format_rejection_reasons(&m.rejections);
                            if let Some(obj) = above.as_object_mut() {
                                obj.insert("window_behavior".to_string(), json!(m.window_behavior));
                                obj.insert("rejections".to_string(), json!(m.rejections));
                                obj.insert("reasons".to_string(), json!(reasons));
                            }
                            tickets_above_your_capability.push(above);
                        }
                    }
                }
                "claimed" | "in_progress" | "unfinished" => in_progress.push(summary),
                "blocked" => blocked.push(summary),
                "pending" => pending.push(summary),
                "review" | "done" => review_or_done_count += 1,
                _ => {}
            }
        }
        // Order best-fitting open tickets first: prioritized/owned, then lighter effort/reasoning/context.
        let effort_rank = |v: &Value| match v["effort_estimate"].as_str() {
            Some("xs") => 0,
            Some("s") => 1,
            Some("m") => 2,
            Some("l") => 3,
            _ => 4,
        };
        let reasoning_rank = |v: &Value| match v["min_reasoning"].as_str() {
            Some("low") => 0,
            Some("medium") => 1,
            Some("high") => 2,
            Some("xhigh") => 3,
            _ => 4,
        };
        tickets_matching_you.sort_by_key(|v| {
            let is_prio = session_id.is_some()
                && (v["priority_session_id"].as_str() == session_id
                    || v["created_by_session_id"].as_str() == session_id);
            (
                if is_prio { 0 } else { 1 },
                effort_rank(v),
                reasoning_rank(v),
                v["min_context"].as_u64().unwrap_or(0),
            )
        });
        // Sort requested tickets so `emergency` urgency appears first for Lead Planner review.
        requested_tickets.sort_by_key(|v| {
            if v["request_urgency"].as_str() == Some("emergency") {
                0
            } else {
                1
            }
        });

        let draft_plans = plans.iter().filter(|p| p.status == "draft").count();
        let ready_plans = plans.iter().filter(|p| p.status == "ready").count();
        let promoted_plans = plans.iter().filter(|p| p.status == "promoted").count();
        let mut active_plans_json: Vec<Value> = Vec::new();
        for p in plans
            .iter()
            .filter(|p| matches!(p.status.as_str(), "draft" | "ready" | "promoted"))
        {
            let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json)
                .map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new("db_error", e.to_string())
                })?;
            active_plans_json.push(json!({
                "plan_id": p.id,
                "title": p.title,
                "kind": p.kind,
                "status": p.status,
                "draft_ticket_count": drafts.len(),
                "approved": p.approved_at.is_some(),
            }));
        }

        let (current_stage, action_mode, next_tool, next_reason, poll_after_ms) =
            if can_manage_tickets && !requested_tickets.is_empty() {
                let first_id = requested_tickets[0]["id"].as_str().unwrap_or("");
                let first_state = requested_tickets[0]["state"]
                    .as_str()
                    .unwrap_or("requested");
                let urg = requested_tickets[0]["request_urgency"]
                    .as_str()
                    .unwrap_or("normal");
                (
                    "execution",
                    "review_request",
                    "ticket.approve_request",
                    format!(
                        "Worker bugfix request '{first_id}' (state='{first_state}', urgency='{urg}') awaits Lead Planner review. Inspect via ticket.read; call ticket.review_request to pause the emergency timer while evaluating, then ticket.approve_request or ticket.reject_request before creating new plans/tickets."
                    ),
                    Value::Null,
                )
            } else if !my_priority_tickets.is_empty() {
                let first_id = my_priority_tickets[0]["id"].as_str().unwrap_or("");
                let first_state = my_priority_tickets[0]["state"].as_str().unwrap_or("");
                (
                    "execution",
                    "claim",
                    "ticket.claim",
                    format!(
                        "Your prioritized/requested/emergency ticket '{first_id}' (state='{first_state}') is ready for you to claim. Call ticket.claim immediately."
                    ),
                    Value::Null,
                )
            } else if !my_active_tickets.is_empty() {
                let first_id = my_active_tickets[0]["id"].as_str().unwrap_or("");
                let first_state = my_active_tickets[0]["state"].as_str().unwrap_or("");
                let first_on_hold = my_active_tickets[0]["on_hold"].as_bool().unwrap_or(false);
                if first_on_hold {
                    (
                        "execution",
                        "extend_claim",
                        "ticket.extend_claim",
                        format!(
                            "Your active ticket '{first_id}' is on hold after its claim window expired. Call ticket.extend_claim(ticket_id='{first_id}') (allowed once, max 10 minutes) to continue your held work."
                        ),
                        Value::Null,
                    )
                } else if first_state == "claimed" {
                    (
                        "execution",
                        "code",
                        "ticket.update",
                        format!(
                            "You already hold claimed ticket '{first_id}'. Coding is unlocked: call ticket.update(ticket_id='{first_id}', state='in_progress'), then open its manifest files with buffer.open(expires_in_ms<=180000), edit via symbol.*/buffer.patch, check with ticket.check, commit with buffer.commit, and finish review -> done."
                        ),
                        Value::Null,
                    )
                } else {
                    (
                        "execution",
                        "code",
                        "buffer.open",
                        format!(
                            "You already hold active ticket '{first_id}' (state='{first_state}'). Continue editing its manifest files via buffer.open -> symbol.*/buffer.patch -> ticket.check -> buffer.commit -> ticket.update(review -> done)."
                        ),
                        Value::Null,
                    )
                }
            } else if !ready_to_claim.is_empty() {
                let first_id = ready_to_claim[0]["id"].as_str().unwrap_or("");
                (
                    "execution",
                    "claim",
                    "ticket.claim",
                    format!(
                        "Ticket '{first_id}' is open and unblocked; call ticket.claim immediately instead of creating duplicate tickets, then start coding."
                    ),
                    Value::Null,
                )
            } else if !can_manage_tickets {
                let reason = if profiling_required {
                    "Your session is a 'worker' (ticket.create delegation is OFF in Dashboard -> Connected Sessions) and workspace profiling is still incomplete (saving project-profile.md via profile.set_project also requires Delegate knowledge.write). WAIT and poll workflow.status every ~15s until a Lead Planner/Operator completes onboarding or delegates your session — do NOT call ticket.create or plan.create. If the user explicitly asks to start profiling here, NEVER pre-fill from external memory and NEVER bulk-dump a form: interview strictly ONE question per turn (see profile.get -> onboarding_instructions).".to_string()
                } else if !tickets_above_your_capability.is_empty() {
                    format!(
                        "Your session is a 'worker' and {} open ticket(s) exceed your current manifest, window, expertise_refs read log, or env_report (see tickets.tickets_above_your_capability for exact reasons). Update session.set_manifest / session.set_env_report, read required expertise_refs, or wait for matching tickets.",
                        tickets_above_your_capability.len()
                    )
                } else {
                    "Your session is a 'worker' (ticket.create delegation is OFF in Dashboard -> Connected Sessions) and no open tickets are ready to claim yet. WAIT and poll workflow.status (or ticket.list) every ~15s until the Lead Planner or Operator creates/promotes tickets — do NOT call ticket.create or plan.create (will return 403 ticket_create_not_delegated).".to_string()
                };
                (
                    if profiling_required {
                        "profile_onboarding"
                    } else if !tier1_ready {
                        "bootstrap_knowledge"
                    } else if !in_progress.is_empty() || !pending.is_empty() {
                        "execution"
                    } else {
                        "planning"
                    },
                    "wait",
                    "workflow.status",
                    reason,
                    json!(15_000),
                )
            } else if profiling_required {
                let (tool_name, reason) = if user_profiling_required && project_profiling_required {
                    (
                        "profile.set_user",
                        format!(
                            "Fresh (greenfield) workspace: Global User Profile and Tier 0 {knowledge_dir}/project-profile.md are missing (planning/knowledge tools are hard-blocked). Project profiling is MANDATORY for fresh projects (must reach >= 80% shared definition confidence and explicit user_confirmed=true). Global User Profile is optional only if the user confirms 'yes, skip user-profiling'. STRICT GATEKEEPER RULE: NEVER pre-fill/guess profile values from external memory and NEVER bulk-dump multiple questions or a form in one message. Interview strictly ONE question per turn (see profile.get -> onboarding_instructions & prompt 'mcp-studio-profile-onboarding'), clarify vague/contradictory answers, confirm the summary, then save via profile.set_user + profile.set_project."
                        ),
                    )
                } else if user_profiling_required {
                    (
                        "profile.set_user",
                        "Fresh (greenfield) workspace: Global User Profile is missing (blocked until completed or explicitly confirmed skipped). STRICT GATEKEEPER RULE: NEVER pre-fill/guess fields from external memory and NEVER bulk-dump questions in one message. Interview the user strictly ONE question per turn as a gatekeeper, clarify vague or contradictory preferences, confirm the summary, then call profile.set_user. If the user asks to skip, ask them to press or type 'yes, skip user-profiling' BEFORE calling profile.skip(scope='user', confirmation='yes, skip user-profiling').".to_string(),
                    )
                } else if is_brownfield {
                    (
                        "profile.set_project",
                        format!(
                            "Existing (brownfield) workspace: Tier 0 {knowledge_dir}/project-profile.md is missing (planning/knowledge tools are blocked until aligned). Follow the brownfield profiling protocol (NEVER bulk-dump a form): (1) inspect {knowledge_dir}/ if present via knowledge.list/knowledge.read; (2) ask the user's permission to inspect source files (file.list, file.read, code.grep, symbol.*) to verify project profiling accurately; (3) present the draft project profile AND ask about missing/unclear items ONE question per turn; (4) save via profile.set_project(user_confirmed=true, confidence_score>=80) ONLY once shared definition confidence is >= 80% and the user confirms."
                        ),
                    )
                } else {
                    (
                        "profile.set_project",
                        format!(
                            "Fresh (greenfield) workspace: Tier 0 {knowledge_dir}/project-profile.md is MANDATORY and cannot be skipped. STRICT GATEKEEPER RULE: NEVER pre-fill/guess values from external memory and NEVER bulk-dump multiple questions/fields in one message. Run the project onboarding interview strictly ONE question per turn as a gatekeeper, challenge ambiguities, present the summary for confirmation, and call profile.set_project(user_confirmed=true, confidence_score>=80) once shared definition confidence is >= 80%."
                        ),
                    )
                };
                (
                    "profile_onboarding",
                    "onboard_profile",
                    tool_name,
                    reason,
                    Value::Null,
                )
            } else if !tier1_ready {
                (
                    "bootstrap_knowledge",
                    "bootstrap",
                    "knowledge.scaffold",
                    if can_write_knowledge {
                        if is_brownfield {
                            format!(
                                "Brownfield workspace: audit the existing codebase for the requested feature/task and write {knowledge_dir}/ docs first (docs/ for technical docs, features/{{feature_name}}_prd.md, features/{{feature_name}}_plan.md, and {knowledge_dir}/roadmap.md) via knowledge.scaffold / knowledge.write before creating tickets."
                            )
                        } else {
                            format!(
                                "{knowledge_dir}/ foundation docs are missing. Run knowledge.scaffold (creates docs/architecture.md, {knowledge_dir}/roadmap.md, and features/{{feature_name}}_{{prd,plan}}.md) or knowledge.write before creating plans or tickets."
                            )
                        }
                    } else {
                        format!(
                            "{knowledge_dir}/ foundation docs are missing, and your session lacks knowledge.write delegation. Ask the operator to enable Delegate knowledge.write in Dashboard -> Connected Sessions, then write {knowledge_dir}/ docs before creating tickets."
                        )
                    },
                    Value::Null,
                )
            } else if let Some(p) = plans.iter().find(|p| p.status == "ready") {
                if require_approval && p.approved_at.is_none() {
                    (
                        "planning",
                        "wait",
                        "plan.read",
                        format!(
                            "Plan '{}' is ready but awaiting operator approval in the Dashboard before plan.promote.",
                            p.id
                        ),
                        json!(15_000),
                    )
                } else {
                    (
                        "planning",
                        "promote",
                        "plan.promote",
                        format!(
                            "Plan '{}' is ready; call plan.promote to materialize all draft_tickets atomically.",
                            p.id
                        ),
                        Value::Null,
                    )
                }
            } else if let Some(p) = plans.iter().find(|p| p.status == "draft") {
                (
                    "planning",
                    "validate",
                    "plan.validate",
                    format!(
                        "Plan '{}' is in draft; run plan.validate to verify manifest & dependencies before promoting.",
                        p.id
                    ),
                    Value::Null,
                )
            } else if review_or_done_count > 0 && blocked.is_empty() {
                (
                    "review_and_sync",
                    "plan",
                    "plan.create",
                    format!(
                        "All active tickets are in review/done. Verify with job.start, archive completed tickets via ticket.delete (auto-syncs {knowledge_dir}/), or start the next Plan."
                    ),
                    Value::Null,
                )
            } else {
                (
                    "planning",
                    "plan",
                    "plan.create",
                    format!(
                        "Foundation {knowledge_dir}/ docs exist and no active tickets/plans are queued. Create a Plan (plan.create) for multi-ticket sprints/milestones, or ticket.create for a single isolated task."
                    ),
                    Value::Null,
                )
            };

        let knowledge_json = match tier_report {
            Some(r) => json!({
                "project_profile_ready": r.project_profile_ready,
                "tier1_ready": r.tier1_ready,
                "tier1_present": r.tier1_present,
                "tier1_missing": r.tier1_missing,
                "tier2_features": r.tier2_features,
                "tier3_roadmap": r.tier3_roadmap,
                "missing_recommended": r.missing_recommended,
            }),
            None => json!({
                "project_profile_ready": false,
                "tier1_ready": false,
                "tier1_present": [],
                "tier1_missing": [format!("{knowledge_dir}/docs/architecture.md")],
                "tier2_features": [],
                "tier3_roadmap": [],
                "missing_recommended": ["workspace project_dir is not configured"],
            }),
        };

        let active_profile_json = json!({
            "project_mode": project_mode,
            "profiling_skipped": profiling_skipped,
            "user_profile_skipped": user_profile_skipped,
            "profiling_required": profiling_required,
            "user_profiling_required": user_profiling_required,
            "project_profiling_required": project_profiling_required,
            "user_profile_ready": user_profile_ready,
            "project_profile_ready": project_profile_ready,
            "user_profile": user_profile,
            "project_profile": project_profile,
            "compact_digest": compact_digest,
            "audit_cadence": project_profile.as_ref().map(|p| p.audit_cadence.as_str()),
            "changes_since_audit": changes_since_audit,
            "audit_due": audit_due,
            "audit_deferred": audit_deferred,
            "audit_deferred_until_changes": deferral.deferred_until_changes,
            "audit_deferred_reason": deferral.reason,
            "audit_skills": project_profile.as_ref().map(|p| p.audit_skills.clone()).unwrap_or_default(),
            "dod": project_profile.as_ref().map(|p| json!({
                "preset": p.dod_preset.as_str(),
                "items": p.dod_items,
            })),
        });

        let ws_gates = match proj_dir.as_deref() {
            Some(d) => crate::knowledges::read_workspace_gates_in(d, &knowledge_dir)
                .map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new(
                        "profile_error",
                        format!("failed to read workspace gates: {e}"),
                    )
                })?
                .or_else(|| {
                    project_profile
                        .as_ref()
                        .map(mcp_studio_core::profile::ProjectProfile::effective_gates)
                })
                .unwrap_or_default(),
            None => mcp_studio_core::profile::WorkspaceGates::default(),
        };
        let workspace_gates_json = json!({
            "srp_gate": ws_gates.srp_gate.as_str(),
            "commit_parity_gate": ws_gates.commit_parity_gate,
            "lsp_diagnostic_gate": ws_gates.lsp_diagnostic_gate,
            "verification_gate": ws_gates.verification_gate,
            "disabled_primary_gates": ws_gates.disabled_primary_gates(),
            "hard_locked": mcp_studio_core::profile::HARD_LOCKED_WORKSPACE_INVARIANTS,
            "summary": ws_gates.compact_summary(),
        });

        Ok(json!({
            "workspace_id": workspace_id,
            "knowledge_dir": knowledge_dir,
            "current_stage": current_stage,
            "require_plan_approval": require_approval,
            "workspace_gates": workspace_gates_json,
            "active_profile": active_profile_json,
            "effort_calibration": calibration_samples.as_ref().map(|samples| {
                mcp_studio_core::probes::compute_effort_calibration(samples, &cap_policy)
            }),
            "session_role": {
                "session_id": session_id,
                "alias": sess_rec.as_ref().map(|s| s.alias.as_str()).filter(|a| !a.is_empty()),
                "role": role_name,
                "can_manage_tickets": can_manage_tickets,
                "can_write_knowledge": can_write_knowledge,
                "lsp_exec_delegated": lsp_exec_delegated,
                "can_exec_lsp": lsp_exec_delegated,
                "available_window": session_snapshot.available_window.as_str(),
                "derived_tier": derived_tier.as_str(),
                "manifest_count": session_snapshot.models.len(),
                "env_report": session_snapshot.env_report,
                "my_active_tickets": my_active_tickets,
            },
            "knowledge": knowledge_json,
            "plans": {
                "draft": draft_plans,
                "ready": ready_plans,
                "promoted": promoted_plans,
                "active": active_plans_json,
            },
            "tickets": {
                "ready_to_claim": ready_to_claim,
                "tickets_matching_you": tickets_matching_you,
                "tickets_above_your_capability": tickets_above_your_capability,
                "requested": requested_tickets,
                "emergency": emergency_tickets,
                "my_priority": my_priority_tickets,
                "in_progress": in_progress,
                "blocked": blocked,
                "pending": pending,
            },
            "next_recommended_action": {
                "mode": action_mode,
                "tool": next_tool,
                "reason": next_reason,
                "poll_after_ms": poll_after_ms,
                "rules": [
                    "Call workflow.status first to inspect session_role and active stage.",
                    "Worker sessions (can_manage_tickets=false) MUST wait and poll workflow.status when ready_to_claim is empty; never call ticket.create or plan.create without Dashboard delegation.",
                    "If a worker discovers a concrete bug outside active ticket scope, submit ticket.request (bugfix, reason, knowledge_refs, files, urgency='normal'|'emergency'; emergency max 5 active/session, 3-minute auto-escalation unless paused under_review).",
                    format!("Do not create tickets before relevant {knowledge_dir}/ docs exist (Tier 1 -> Tier 2 -> Tier 3)."),
                    "Use plan.create -> plan.validate -> plan.promote for multi-ticket sprints or milestones (>= 2 tickets); use ticket.create only for 1 isolated task.",
                    "If ready_to_claim or my_priority is non-empty, call ticket.claim instead of creating duplicate tickets."
                ]
            },
            "ticket_creation_rules": {
                "requires_session_delegation": true,
                "requires_knowledges_first": true,
                "required_fields": ["session_id", "title", "ticket_type", "knowledge_refs", "files"],
                "files_item_schema": {
                    "op": "create | update | delete",
                    "path": format!("relative/path (never {knowledge_dir}/)"),
                    "symbol": "optional_symbol"
                },
                "batch_vs_single": "Use plan.create -> plan.validate -> plan.promote for >= 2 tickets; use ticket.create only for 1 isolated task."
            },
            "coding_lifecycle": {
                "coding_allowed_now": !my_active_tickets.is_empty(),
                "hard_gate": "NEVER edit or create source files before ticket.claim succeeds for your session_id. Read-only exploration (file.list, file.read, code.grep, symbol.*) is always allowed.",
                "virtual_buffer_default_ttl_ms": domain::DEFAULT_VIRTUAL_SESSION_TTL_MS,
                "virtual_buffer_max_ttl_ms": domain::MAX_VIRTUAL_SESSION_TTL_MS,
                "steps": [
                    "1. ticket.claim(ticket_id)",
                    "2. ticket.update(ticket_id, state='in_progress')",
                    "3. buffer.open(ticket_id, path) // optional expires_in_ms (default 10m, max 30m, auto-renews)",
                    "4. symbol.replace/insert/rename/delete or buffer.patch",
                    "5. ticket.check()",
                    "6. buffer.commit(ticket_id)",
                    "7. ticket.update(ticket_id, state='review') -> ticket.update(ticket_id, state='done')"
                ],
                "builtin_skills": [
                    "mcp-studio-workflow",
                    "mcp-studio-ticket-rules",
                    "mcp-studio-coding-loop",
                    "mcp-studio-worker-sync"
                ]
            }
        }))
    }
}
