//! Workflow, profile, and plan tool schemas.

use serde_json::{Value, json};

use super::helpers::{b, file_target_item_schema, i, s, schema_with, str_arr};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "workflow.status" => schema_with(session_prop, vec![], &[]),
        "profile.get" => schema_with(
            session_prop,
            vec![(
                "stack",
                s(
                    "Optional stack hint (e.g. 'rust', 'typescript', 'godot') to tailor offline-safe audit skill recommendations.",
                ),
            )],
            &[],
        ),
        "profile.set_user" => schema_with(
            session_prop,
            vec![
                (
                    "role",
                    s("User role (e.g. solo_dev, tech_lead, team_engineer, founder, learner)."),
                ),
                (
                    "engineering_maturity",
                    s("Overall software engineering maturity, independent of this repo's stack."),
                ),
                (
                    "autonomy_level",
                    json!({ "type": "string", "enum": ["execute_first", "ask_on_architecture", "strict_gate"], "description": "How autonomously AI agents should act." }),
                ),
                (
                    "tradeoff_bias",
                    s(
                        "Decision bias when principles collide (e.g. pragmatic_value_first, exhaustive_hardening).",
                    ),
                ),
                (
                    "communication_style",
                    s("Preferred response style (e.g. concise_direct, analytical)."),
                ),
                (
                    "pushback_level",
                    s(
                        "How strongly AI should challenge over-engineering or risky designs (e.g. sparring_partner, compliant).",
                    ),
                ),
                (
                    "negative_constraints",
                    str_arr("Explicit list of behaviors AI agents must avoid."),
                ),
            ],
            &[],
        ),
        "profile.set_project" => schema_with(
            session_prop,
            vec![
                (
                    "project_type",
                    s("Project type (e.g. backend_service, cli, game, library, web_app)."),
                ),
                (
                    "phase",
                    json!({ "type": "string", "enum": ["prototype", "dev", "production"], "description": "Current project lifecycle phase." }),
                ),
                (
                    "stack_familiarity",
                    s("User's familiarity with this specific project's stack."),
                ),
                (
                    "principles",
                    str_arr(
                        "Selected engineering principles in priority order (e.g. ['KISS', 'YAGNI', 'SRP']).",
                    ),
                ),
                (
                    "audit_cadence",
                    json!({ "type": "string", "enum": ["every_change", "every_n_turns", "per_feature", "per_release"], "description": "Server-tracked audit cadence." }),
                ),
                (
                    "audit_every_n",
                    i("Threshold N when audit_cadence is 'every_n_turns' (1..=100)."),
                ),
                (
                    "audit_skills_source",
                    s(&format!(
                        "Audit skill catalog URL (default {}), 'local', or 'none'.",
                        mcp_studio_core::profile::DEFAULT_AUDIT_SKILLS_REPO
                    )),
                ),
                (
                    "audit_skills",
                    str_arr(
                        "Selected audit skill names to record in skills-lock.json (offline-safe).",
                    ),
                ),
                (
                    "install_audit_skills",
                    b(
                        "If true (default when audit_skills is non-empty), sync selected skills offline-safe into skills-lock.json.",
                    ),
                ),
                (
                    "dod_preset",
                    json!({ "type": "string", "enum": ["prototype", "strict_dev", "custom"], "description": "Definition of Done baseline preset." }),
                ),
                (
                    "dod_items",
                    str_arr("Explicit Definition of Done checklist items."),
                ),
                ("vision", s("Project vision and core workflow summary.")),
                ("v1_target", s("What a successful v1 looks like.")),
                (
                    "future_potential",
                    s("Future expansions to keep the door open for without building now."),
                ),
                (
                    "hard_constraints",
                    str_arr("Non-negotiable technical or product constraints."),
                ),
                ("non_goals", str_arr("Explicit out-of-scope items.")),
                (
                    "project_constraints",
                    str_arr("Additional repo-specific negative rules."),
                ),
                (
                    "user_confirmed",
                    b(
                        "REQUIRED (must be true): confirms the user reviewed the draft project profile and missing items and approved saving.",
                    ),
                ),
                (
                    "confidence_score",
                    json!({ "type": "integer", "minimum": 80, "maximum": 100, "description": "REQUIRED (0..=100, minimum 80): shared definition alignment confidence score between AI and user before saving." }),
                ),
            ],
            &["user_confirmed", "confidence_score"],
        ),
        "profile.skip" => schema_with(
            session_prop,
            vec![
                (
                    "scope",
                    json!({ "type": "string", "enum": ["user", "project", "all"], "default": "all", "description": "'user' skips Global User Profile globally, 'project' skips workspace Project Profile, 'all' skips both." }),
                ),
                (
                    "skipped",
                    b(
                        "Set true (default) to persistently skip/decline profiling (requires exact confirmation phrase), or false to re-enable.",
                    ),
                ),
                (
                    "confirmation",
                    s(
                        "REQUIRED when skipped=true. Exact phrase confirmed by the user: 'yes, skip user-profiling' (scope='user'), 'yes, skip project-profiling' (scope='project'), or 'yes, skip profiling' (scope='all').",
                    ),
                ),
            ],
            &[],
        ),
        "profile.mark_audit_done" => schema_with(session_prop, vec![], &[]),
        "profile.defer_audit" => schema_with(
            session_prop,
            vec![
                (
                    "defer_for_changes",
                    i("Number of additional changes to defer audit_due for (1..=25, default 5)."),
                ),
                (
                    "reason",
                    s("Lead-acknowledged reason for deferring (e.g. 'active fix wave')."),
                ),
                (
                    "clear",
                    b("If true, clear any active audit deferral immediately (default false)."),
                ),
            ],
            &[],
        ),
        "plan.create" => schema_with(
            session_prop,
            vec![
                (
                    "title",
                    s("Short title for the sprint, milestone, epic, or hotfix plan."),
                ),
                (
                    "goal",
                    s(
                        "Clear objective and acceptance goal for the plan (required before plan.validate/plan.promote).",
                    ),
                ),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["sprint", "milestone", "epic", "hotfix"], "default": "sprint", "description": "Plan category." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "Existing <knowledge_dir>/ document paths backing this plan (e.g. ['<knowledge_dir>/docs/prd.md']).",
                    ),
                ),
                (
                    "milestones",
                    json!({
                        "type": "array",
                        "description": "Optional milestones with exit_criteria.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": s("Milestone ID, e.g. 'M1'."),
                                "title": s("Milestone title."),
                                "exit_criteria": str_arr("Verification criteria required to finish this milestone.")
                            },
                            "required": ["id", "title", "exit_criteria"]
                        }
                    }),
                ),
                (
                    "draft_tickets",
                    json!({
                        "type": "array",
                        "description": "1..=50 draft tickets to be validated and promoted atomically into real Task Board tickets.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "ref_key": s("Unique local key within this plan (e.g. 'T1', 'T2') used in depends_on_keys."),
                                "milestone": s("Optional milestone ID matching milestones[].id."),
                                "title": s("Ticket title."),
                                "description": s("Detailed implementation notes."),
                                "ticket_type": json!({ "type": "string", "enum": ["feature", "refactor", "bugfix", "cleanup"] }),
                                "files": { "type": "array", "items": file_target_item_schema(), "description": "Declarative files manifest for this ticket." },
                                "depends_on_keys": str_arr("Local ref_key dependencies within this plan (must form a DAG)."),
                                "depends_on_tickets": str_arr("Optional existing workspace ticket_id dependencies."),
                                "knowledge_refs": str_arr("Optional <knowledge_dir>/ paths (falls back to plan.knowledge_refs if empty).")
                            },
                            "required": ["ref_key", "title", "files"]
                        }
                    }),
                ),
            ],
            &["title"],
        ),
        "plan.update" => schema_with(
            session_prop,
            vec![
                ("plan_id", s("ID of a draft or ready Plan to update.")),
                ("title", s("Updated plan title.")),
                ("goal", s("Updated plan goal.")),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["sprint", "milestone", "epic", "hotfix"] }),
                ),
                ("knowledge_refs", str_arr("Updated <knowledge_dir>/ paths.")),
                (
                    "milestones",
                    json!({ "type": "array", "description": "Updated milestones list." }),
                ),
                (
                    "draft_tickets",
                    json!({ "type": "array", "description": "Updated draft_tickets list." }),
                ),
            ],
            &["plan_id"],
        ),
        "plan.list" => schema_with(
            session_prop,
            vec![
                (
                    "status",
                    json!({ "type": "string", "enum": ["all", "draft", "ready", "promoted", "completed", "cancelled"], "description": "Optional status filter." }),
                ),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["all", "sprint", "milestone", "epic", "hotfix"], "description": "Optional kind filter." }),
                ),
            ],
            &[],
        ),
        "plan.read" | "plan.validate" | "plan.promote" => schema_with(
            session_prop,
            vec![("plan_id", s("Target Plan ID."))],
            &["plan_id"],
        ),
        _ => return None,
    })
}
