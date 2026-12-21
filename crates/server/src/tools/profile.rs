//! User & Project Profile Constitution tools (`profile.get`, `profile.set_user`,
//! `profile.set_project`, `profile.skip`, `profile.mark_audit_done`, F23 / D41).

use std::path::PathBuf;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{ToolRuntime, workspace_knowledge_dir, workspace_project_dir};

impl ToolRuntime {
    /// Profile & Constitution tools (`profile.get`, `profile.set_user`, `profile.set_project`,
    /// `profile.mark_audit_done` — F23 / D41).
    /// Hard gate: block greenfield planning/knowledge mutations until profiling is completed
    /// or explicitly confirmed skipped by the user.
    pub(super) fn require_profiling_gate(&self, workspace_id: &str) -> Result<(), ToolFailure> {
        let (proj_dir, knowledge_dir, user_profile_ready, user_profile_skipped, ws_skipped) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws =
                mcp_studio_storage::workspaces::get(conn.conn(), workspace_id).map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to load workspace: {e}"))
                })?;
            let dir = ws
                .as_ref()
                .map(|w| w.project_dir.clone())
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from);
            let kdir = ws
                .as_ref()
                .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
                .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string());
            let u_ready = mcp_studio_storage::profile::get_user_profile(conn.conn())
                .map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to load user profile: {e}"))
                })?
                .is_some();
            let u_skip = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                .map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to load user skip state: {e}"))
                })?;
            let w_skip = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                conn.conn(),
                workspace_id,
            )
            .map_err(|e| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ToolFailure::new(
                    "db_error",
                    format!("failed to load workspace skip state: {e}"),
                )
            })?;
            (dir, kdir, u_ready, u_skip, w_skip)
        };

        let Some(dir) = proj_dir else {
            return Ok(());
        };
        let is_brownfield = crate::knowledges::is_brownfield_project_in(&dir, &knowledge_dir);
        let project_profile_ready =
            crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
                .map_err(|e| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ToolFailure::new(
                        "profile_error",
                        format!("failed to read project profile: {e}"),
                    )
                })?
                .is_some();
        let user_required = !is_brownfield && !user_profile_ready && !user_profile_skipped;
        let project_required = if is_brownfield {
            !project_profile_ready && !ws_skipped
        } else {
            !project_profile_ready
        };
        if user_required {
            return Err(ToolFailure::new(
                "profiling_required",
                "Global User Profile is required before creating docs, plans, or tickets in a fresh (greenfield) workspace. Interview the user ONE question at a time as a gatekeeper and save via profile.set_user — or if the user wants to skip, ask them to press or type 'yes, skip user-profiling' and then call profile.skip(scope='user', confirmation='yes, skip user-profiling').",
            ));
        }
        if project_required {
            if is_brownfield {
                return Err(ToolFailure::new(
                    "profiling_required",
                    format!(
                        "Project Profile ({knowledge_dir}/project-profile.md) is required for this existing (brownfield) workspace before creating docs, plans, or tickets. First inspect {knowledge_dir}/ if present, ask the user's permission to study source files to verify profiling, present the draft + missing items to the user, and save via profile.set_project(user_confirmed=true, confidence_score>=80) once shared definition confidence is >= 80%."
                    ),
                ));
            }
            return Err(ToolFailure::new(
                "profiling_required",
                format!(
                    "Initial Project Profile ({knowledge_dir}/project-profile.md) is MANDATORY for fresh (greenfield) workspaces and cannot be skipped. Interview the user ONE question at a time as a gatekeeper, confirm the draft, and call profile.set_project(user_confirmed=true, confidence_score>=80) once shared definition confidence is >= 80%."
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn handle_profile_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir, knowledge_dir) = {
            let conn = mcp_studio_core::lock(&self.db);
            (
                workspace_project_dir(conn.conn(), workspace_id).inspect_err(|_| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                })?,
                workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                })?,
            )
        };

        let parse_str_list = |key: &str| -> Option<Vec<String>> {
            args.get(key).and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
        };

        match tool {
            "profile.get" => {
                let (
                    user_profile,
                    changes_since_audit,
                    deferral,
                    profiling_skipped,
                    user_profile_skipped,
                ) = {
                    let conn = mcp_studio_core::lock(&self.db);
                    let u = mcp_studio_storage::profile::get_user_profile(conn.conn())
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let c = mcp_studio_storage::profile::get_workspace_audit_changes(
                        conn.conn(),
                        workspace_id,
                    )
                    .unwrap_or(0);
                    let d = mcp_studio_storage::profile::get_workspace_audit_deferral(
                        conn.conn(),
                        workspace_id,
                    )
                    .unwrap_or_default();
                    let sk = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                        conn.conn(),
                        workspace_id,
                    )
                    .unwrap_or(false);
                    let usk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                        .unwrap_or(false);
                    (u, c, d, sk, usk)
                };
                let project_mode = if proj_dir
                    .as_deref()
                    .is_some_and(|d| crate::knowledges::is_brownfield_project_in(d, &knowledge_dir))
                {
                    "brownfield"
                } else {
                    "greenfield"
                };
                let project_profile = match proj_dir.as_deref() {
                    Some(d) => crate::knowledges::read_project_profile_in(d, &knowledge_dir)
                        .map_err(|e| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            ToolFailure::new(
                                "profile_error",
                                format!("failed to read project profile: {e}"),
                            )
                        })?,
                    None => None,
                };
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
                let stack_hint = args
                    .get("stack")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| {
                        project_profile
                            .as_ref()
                            .map(|p| p.stack_familiarity.as_str())
                            .unwrap_or("")
                    });
                let type_hint = project_profile
                    .as_ref()
                    .map(|p| p.project_type.as_str())
                    .unwrap_or("service");
                let recommended =
                    mcp_studio_core::profile::recommended_audit_skills(stack_hint, type_hint);
                let user_profiling_needed =
                    project_mode == "greenfield" && user_profile.is_none() && !user_profile_skipped;
                let project_profiling_needed = project_profile.is_none()
                    && (project_mode == "greenfield" || !profiling_skipped);
                let onboarding_instructions = if user_profiling_needed || project_profiling_needed {
                    let (next_scope, next_question_hint) = if user_profiling_needed {
                        (
                            "user",
                            "Ask ONLY User Profile Q1 right now: ask about the user's day-to-day role (solo_dev, tech_lead, team_engineer, founder, learner) and overall engineering maturity. Wait for the user's reply before asking Q2. If the user asks to skip, ask them to confirm 'yes, skip user-profiling' first.".to_string(),
                        )
                    } else if project_mode == "greenfield" {
                        (
                            "project",
                            "Ask ONLY Project Profile Q1 (Vision & Core Flow) right now: ask what the user is building and how the core workflow works from start to finish. Wait for their reply before asking Q2.".to_string(),
                        )
                    } else {
                        (
                            "project",
                            format!(
                                "Brownfield project: first inspect {knowledge_dir}/ if present, then ask the user's permission to inspect source files to verify profiling accurately before drafting. Clarify missing items ONE question per turn."
                            ),
                        )
                    };
                    json!({
                        "required": true,
                        "mode": "one_question_per_turn",
                        "next_scope": next_scope,
                        "forbidden": [
                            "Do NOT bulk-dump multiple profiling questions or a full form in a single message.",
                            "Do NOT pre-fill, guess, or propose a complete user_profile/project_profile draft from external AI memory or system instructions before interviewing the user."
                        ],
                        "next_question_hint": next_question_hint,
                        "prompt_ref": "mcp-studio-profile-onboarding",
                    })
                } else {
                    Value::Null
                };

                Ok(json!({
                    "workspace_id": workspace_id,
                    "knowledge_dir": knowledge_dir,
                    "project_mode": project_mode,
                    "profiling_skipped": profiling_skipped,
                    "user_profile_skipped": user_profile_skipped,
                    "user_profile": user_profile,
                    "project_profile": project_profile,
                    "compact_digest": compact_digest,
                    "changes_since_audit": changes_since_audit,
                    "audit_due": audit_due,
                    "audit_deferred": audit_deferred,
                    "audit_deferred_until_changes": deferral.deferred_until_changes,
                    "audit_deferred_reason": deferral.reason,
                    "recommended_audit_skills": recommended,
                    "onboarding_instructions": onboarding_instructions,
                }))
            }
            "profile.set_user" => {
                let mut profile = {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::profile::get_user_profile(conn.conn())
                        .map_err(|e| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            ToolFailure::new(
                                "db_error",
                                format!("failed to load user profile: {e}"),
                            )
                        })?
                        .unwrap_or_default()
                };
                if let Some(v) = args.get("role").and_then(|v| v.as_str()) {
                    profile.role = v.trim().to_string();
                }
                if let Some(v) = args.get("engineering_maturity").and_then(|v| v.as_str()) {
                    profile.engineering_maturity = v.trim().to_string();
                }
                if let Some(v) = args.get("autonomy_level").and_then(|v| v.as_str()) {
                    profile.autonomy_level = mcp_studio_core::profile::AutonomyLevel::parse(v)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?;
                }
                if let Some(v) = args.get("tradeoff_bias").and_then(|v| v.as_str()) {
                    profile.tradeoff_bias = v.trim().to_string();
                }
                if let Some(v) = args.get("communication_style").and_then(|v| v.as_str()) {
                    profile.communication_style = v.trim().to_string();
                }
                if let Some(v) = args.get("pushback_level").and_then(|v| v.as_str()) {
                    profile.pushback_level = v.trim().to_string();
                }
                if let Some(list) = parse_str_list("negative_constraints") {
                    profile.negative_constraints = list;
                }
                profile
                    .validate()
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;

                let saved = {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::profile::upsert_user_profile(conn.conn(), &profile, now)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                };
                Ok(json!({
                    "saved": true,
                    "scope": "global_sqlite",
                    "user_profile": saved,
                }))
            }
            "profile.set_project" => {
                let dir = proj_dir.ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("workspace project_dir is not configured for {knowledge_dir}/project-profile.md"),
                    )
                })?;

                let delegated = match session_id {
                    Some(sid) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        super::can_knowledge_write_conn(conn.conn(), workspace_id, Some(sid), now)
                            .inspect_err(|_| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        })?
                    }
                    None => true,
                };
                if !delegated {
                    return Err(ToolFailure::new(
                        "knowledge_write_not_delegated",
                        "profile.set_project requires active session delegation; enable Delegate knowledge.write in Dashboard -> Connected Sessions",
                    ));
                }

                const MIN_PROFILING_CONFIDENCE: u64 = 80;
                let is_brownfield =
                    crate::knowledges::is_brownfield_project_in(&dir, &knowledge_dir);
                let user_confirmed = args
                    .get("user_confirmed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !user_confirmed {
                    let msg = if is_brownfield {
                        format!(
                            "Explicit user confirmation is required before writing {knowledge_dir}/project-profile.md. For this existing (brownfield) project: (1) study {knowledge_dir}/ if present, (2) ask permission to study source files to verify profiling, (3) present the draft project profile AND ask the user about any missing/unclear items, then call profile.set_project(..., user_confirmed=true, confidence_score>=80) ONLY after the user confirms."
                        )
                    } else {
                        format!(
                            "Explicit user confirmation is required before writing {knowledge_dir}/project-profile.md. Present the distilled project profile draft and any missing/unclear items to the user, ask if it is accurate, and call profile.set_project(..., user_confirmed=true, confidence_score>=80) ONLY after the user confirms."
                        )
                    };
                    return Err(ToolFailure::new("confirmation_required", msg));
                }

                let confidence_score = args
                    .get("confidence_score")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "alignment_gate_failed",
                            format!("confidence_score (0..=100, minimum 80) is required to prove >= 80% shared definition alignment with the user before writing {knowledge_dir}/project-profile.md."),
                        )
                    })?;
                if confidence_score > 100 {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        "confidence_score must be in 0..=100",
                    ));
                }
                if confidence_score < MIN_PROFILING_CONFIDENCE {
                    return Err(ToolFailure::new(
                        "alignment_gate_failed",
                        format!(
                            "Shared definition confidence ({confidence_score}%) is below the required {MIN_PROFILING_CONFIDENCE}% minimum gate. Continue clarifying missing or ambiguous items with the user one question at a time until confidence_score >= {MIN_PROFILING_CONFIDENCE} and the user confirms."
                        ),
                    ));
                }

                let mut profile = crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
                    .map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new(
                            "profile_error",
                            format!("failed to read project profile: {e}"),
                        )
                    })?
                    .unwrap_or_default();

                if let Some(v) = args.get("project_type").and_then(|v| v.as_str()) {
                    profile.project_type = v.trim().to_string();
                }
                if let Some(v) = args.get("phase").and_then(|v| v.as_str()) {
                    profile.phase = mcp_studio_core::profile::ProjectPhase::parse(v)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?;
                }
                if let Some(v) = args.get("stack_familiarity").and_then(|v| v.as_str()) {
                    profile.stack_familiarity = v.trim().to_string();
                }
                if let Some(list) = parse_str_list("principles") {
                    profile.principles = list;
                }
                if let Some(v) = args.get("audit_cadence").and_then(|v| v.as_str()) {
                    profile.audit_cadence = mcp_studio_core::profile::AuditCadence::parse(v)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?;
                }
                if let Some(v) = args.get("audit_every_n").and_then(|v| v.as_u64()) {
                    profile.audit_every_n = v.clamp(1, 100) as u32;
                }
                if let Some(v) = args.get("audit_skills_source").and_then(|v| v.as_str()) {
                    profile.audit_skills_source = v.trim().to_string();
                }
                if let Some(list) = parse_str_list("audit_skills") {
                    profile.audit_skills = list;
                }
                if let Some(v) = args.get("dod_preset").and_then(|v| v.as_str()) {
                    let preset = mcp_studio_core::profile::DodPreset::parse(v)
                        .map_err(|e| ToolFailure::new("invalid_params", e))?;
                    profile.dod_preset = preset;
                    if args.get("dod_items").is_none()
                        && preset != mcp_studio_core::profile::DodPreset::Custom
                    {
                        profile.dod_items = preset.default_items();
                    }
                }
                if let Some(list) = parse_str_list("dod_items") {
                    profile.dod_items = list;
                }
                if let Some(v) = args.get("vision").and_then(|v| v.as_str()) {
                    profile.vision = v.trim().to_string();
                }
                if let Some(v) = args.get("v1_target").and_then(|v| v.as_str()) {
                    profile.v1_target = v.trim().to_string();
                }
                if let Some(v) = args.get("future_potential").and_then(|v| v.as_str()) {
                    profile.future_potential = v.trim().to_string();
                }
                if let Some(list) = parse_str_list("hard_constraints") {
                    profile.hard_constraints = list;
                }
                if let Some(list) = parse_str_list("non_goals") {
                    profile.non_goals = list;
                }
                if let Some(list) = parse_str_list("project_constraints") {
                    profile.project_constraints = list;
                }

                let (path, recalibration_hint, warnings) =
                    crate::knowledges::write_project_profile_in(
                        &dir,
                        &knowledge_dir,
                        &profile,
                        now,
                    )
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;

                let sync_skills = args
                    .get("install_audit_skills")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(!profile.audit_skills.is_empty());
                let skills_sync = if sync_skills {
                    Some(crate::knowledges::sync_audit_skills_offline_safe(
                        &dir,
                        &profile.audit_skills_source,
                        &profile.audit_skills,
                    ))
                } else {
                    None
                };

                profile.updated_at = now;
                Ok(json!({
                    "saved": true,
                    "path": path,
                    "project_mode": if is_brownfield { "brownfield" } else { "greenfield" },
                    "user_confirmed": true,
                    "confidence_score": confidence_score,
                    "project_profile": profile,
                    "phase_recalibration_hint": recalibration_hint,
                    "audit_skills_sync": skills_sync,
                    "warnings": warnings,
                }))
            }
            "profile.skip" => {
                const CONFIRM_SKIP_USER: &str = "yes, skip user-profiling";
                const CONFIRM_SKIP_PROJECT: &str = "yes, skip project-profiling";
                const CONFIRM_SKIP_ALL: &str = "yes, skip profiling";

                let skipped = args
                    .get("skipped")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let scope = args
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("all")
                    .to_ascii_lowercase();
                let expected_phrase = match scope.as_str() {
                    "user" => CONFIRM_SKIP_USER,
                    "project" => CONFIRM_SKIP_PROJECT,
                    "all" => CONFIRM_SKIP_ALL,
                    other => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            format!(
                                "invalid scope '{other}'; expected 'user', 'project', or 'all'"
                            ),
                        ));
                    }
                };
                let is_brownfield = proj_dir.as_deref().is_some_and(|d| {
                    crate::knowledges::is_brownfield_project_in(d, &knowledge_dir)
                });
                if skipped && !is_brownfield && matches!(scope.as_str(), "project" | "all") {
                    return Err(ToolFailure::new(
                        "profiling_mandatory",
                        "Initial project profiling is MANDATORY for fresh (greenfield) projects and cannot be skipped. Complete the gatekeeper interview and call profile.set_project(user_confirmed=true, confidence_score>=80). Only Global User Profiling can be skipped via profile.skip(scope='user', confirmation='yes, skip user-profiling').",
                    ));
                }
                if skipped {
                    let provided = args
                        .get("confirmation")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    if !provided.eq_ignore_ascii_case(expected_phrase) {
                        return Err(ToolFailure::new(
                            "confirmation_required",
                            format!(
                                "Explicit user confirmation is required before skipping {scope} profiling. Ask the user to press or type the exact phrase '{expected_phrase}', and only call profile.skip(scope='{scope}', confirmation='{expected_phrase}') AFTER the user confirms."
                            ),
                        ));
                    }
                }
                let (ws_skipped, user_skipped) = {
                    let conn = mcp_studio_core::lock(&self.db);
                    match scope.as_str() {
                        "user" => {
                            mcp_studio_storage::profile::set_user_profile_skipped(
                                conn.conn(),
                                skipped,
                                now,
                            )
                            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                        }
                        "project" => {
                            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                                conn.conn(),
                                workspace_id,
                                skipped,
                                now,
                            )
                            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                        }
                        _ => {
                            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                                conn.conn(),
                                workspace_id,
                                skipped,
                                now,
                            )
                            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                            mcp_studio_storage::profile::set_user_profile_skipped(
                                conn.conn(),
                                skipped,
                                now,
                            )
                            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                        }
                    }
                    let ws_sk = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                        conn.conn(),
                        workspace_id,
                    )
                    .map_err(|e| {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ToolFailure::new(
                            "db_error",
                            format!("failed to load workspace skip state: {e}"),
                        )
                    })?;
                    let u_sk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                        .map_err(|e| {
                            self.metrics
                                .persist_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            ToolFailure::new(
                                "db_error",
                                format!("failed to load user skip state: {e}"),
                            )
                        })?;
                    (ws_sk, u_sk)
                };
                Ok(json!({
                    "workspace_id": workspace_id,
                    "scope": scope,
                    "skipped": skipped,
                    "profiling_skipped": ws_skipped,
                    "user_profile_skipped": user_skipped,
                    "updated_at": now,
                }))
            }
            "profile.mark_audit_done" => {
                {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::profile::reset_workspace_audit_counter(
                        conn.conn(),
                        workspace_id,
                        now,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                }
                Ok(json!({
                    "workspace_id": workspace_id,
                    "changes_since_audit": 0,
                    "audit_due": false,
                    "audit_deferred": false,
                    "reset_at": now,
                }))
            }
            "profile.defer_audit" => {
                let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
                if clear {
                    let changes_since_audit = {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::profile::clear_workspace_audit_deferral(
                            conn.conn(),
                            workspace_id,
                            now,
                        )
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                        mcp_studio_storage::profile::get_workspace_audit_changes(
                            conn.conn(),
                            workspace_id,
                        )
                        .unwrap_or(0)
                    };
                    return Ok(json!({
                        "workspace_id": workspace_id,
                        "changes_since_audit": changes_since_audit,
                        "audit_deferred": false,
                        "audit_deferred_until_changes": Value::Null,
                        "audit_deferred_reason": Value::Null,
                        "updated_at": now,
                    }));
                }
                let defer_for_changes = args
                    .get("defer_for_changes")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.min(u32::MAX as u64) as u32)
                    .unwrap_or(5);
                let reason = args
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("lead-acknowledged fix wave");
                let (changes_since_audit, deferral) = {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::profile::set_workspace_audit_deferral(
                        conn.conn(),
                        workspace_id,
                        defer_for_changes,
                        reason,
                        now,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                };
                Ok(json!({
                    "workspace_id": workspace_id,
                    "changes_since_audit": changes_since_audit,
                    "audit_due": false,
                    "audit_deferred": deferral.is_active(changes_since_audit),
                    "audit_deferred_until_changes": deferral.deferred_until_changes,
                    "audit_deferred_reason": deferral.reason,
                    "deferred_at": deferral.deferred_at,
                }))
            }
            _ => Err(ToolFailure::new("unknown_tool", "unknown profile tool")),
        }
    }
}
