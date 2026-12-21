//! Job, cmd, session, git, gh, and agent_support tool schemas.

use serde_json::{Value, json};

use super::helpers::{b, i, s, schema_with, str_arr};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "job.start" => schema_with(
            session_prop,
            vec![
                (
                    "program",
                    s(
                        "Allowed executable name (e.g. 'cargo', 'npm', 'pytest'; shells and disk-mutating binaries like sh/rm/git are blocked).",
                    ),
                ),
                ("args", str_arr("Command arguments array.")),
                ("label", s("Optional human-readable label.")),
                ("timeout_ms", i("Optional timeout in milliseconds.")),
            ],
            &["program"],
        ),
        "job.status" | "job.cancel" => schema_with(
            session_prop,
            vec![("job_id", s("Background job ID returned by job.start."))],
            &["job_id"],
        ),
        "job.log" => schema_with(
            session_prop,
            vec![
                ("job_id", s("Background job ID returned by job.start.")),
                (
                    "offset",
                    i(
                        "Byte cursor offset to read from (default 0; pass next_offset from previous page).",
                    ),
                ),
                (
                    "limit",
                    i("Maximum bytes to return in this page (1..=262144, default 32768)."),
                ),
            ],
            &["job_id"],
        ),
        "job.wait" => schema_with(
            session_prop,
            vec![
                ("job_id", s("Background job ID.")),
                (
                    "max_wait_ms",
                    i("Maximum milliseconds to wait before returning a heartbeat."),
                ),
            ],
            &["job_id"],
        ),
        "job.list" => schema_with(
            session_prop,
            vec![(
                "status",
                json!({ "type": "string", "enum": ["running", "succeeded", "failed", "cancelled", "timed_out"] }),
            )],
            &[],
        ),
        "cmd.list" => schema_with(session_prop, vec![], &[]),
        "cmd.status" => schema_with(
            session_prop,
            vec![
                (
                    "alias",
                    s(
                        "Registered workspace command alias configured in the Dashboard (e.g. 'dev', 'air', 'build').",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Optional ticket ID to associate completed verification evidence with when polling status.",
                    ),
                ),
            ],
            &["alias"],
        ),
        "cmd.exec" => schema_with(
            session_prop,
            vec![
                (
                    "alias",
                    s(
                        "Registered workspace command alias configured in the Dashboard (e.g. 'dev', 'air', 'build').",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Optional ticket ID to bind verification evidence to (defaults to your active in_progress ticket in this workspace).",
                    ),
                ),
                (
                    "restart",
                    b(
                        "If true and the alias is already running, cleanly kill its process group and start it again (default false).",
                    ),
                ),
                (
                    "wait_ms",
                    i(
                        "Optional wait window in milliseconds (50..30000) to wait for completion before returning status + output_tail.",
                    ),
                ),
            ],
            &["alias"],
        ),
        "cmd.kill" => schema_with(
            session_prop,
            vec![(
                "alias",
                s(
                    "Registered workspace command alias to cleanly stop (terminates entire process group).",
                ),
            )],
            &["alias"],
        ),
        "session.alias" => schema_with(
            session_prop,
            vec![(
                "alias",
                s("Human-friendly session name (1..=48 safe chars, e.g. 'Planner' or 'Reviewer')."),
            )],
            &["alias"],
        ),
        "session.set_manifest" => schema_with(
            session_prop,
            vec![
                (
                    "models",
                    json!({
                        "type": "array",
                        "description": "Concrete model entries this session can route to. verified_on_prem is always recomputed server-side from workspace_capability_policy.",
                        "items": {
                            "type": "object",
                            "required": ["model_name", "provider", "family"],
                            "properties": {
                                "model_entry_key": { "type": "string" },
                                "model_name": { "type": "string" },
                                "provider": { "type": "string" },
                                "family": { "type": "string" },
                                "version": { "type": "string" },
                                "effort": { "type": "string", "enum": ["low", "medium", "high", "xhigh"] },
                                "raw_effort": { "type": "string" },
                                "context_window": { "type": "integer", "minimum": 0 },
                                "cost_class": { "type": "string", "enum": ["free", "low", "medium", "high", "frontier"] },
                                "privacy": { "type": "string", "enum": ["cloud", "on_prem"] },
                                "endpoint_hint": { "type": "string" },
                                "credential_tag": { "type": "string" }
                            }
                        }
                    }),
                ),
                (
                    "available_window",
                    json!({ "type": "string", "enum": ["3min", "30min", "4h", "wave"], "description": "Optional available work window for this session." }),
                ),
            ],
            &["models"],
        ),
        "session.set_env_report" => schema_with(
            session_prop,
            vec![
                (
                    "env_report",
                    json!({
                        "type": "object",
                        "additionalProperties": { "type": "boolean" },
                        "description": "Map of capability key -> availability boolean (e.g. {'mlock': true, 'gpu': false}).",
                    }),
                ),
                (
                    "available_window",
                    json!({ "type": "string", "enum": ["3min", "30min", "4h", "wave"], "description": "Optional available work window for this session." }),
                ),
            ],
            &["env_report"],
        ),
        "session.reputation" => schema_with(
            session_prop,
            vec![(
                "scope",
                json!({
                    "type": "string",
                    "enum": ["session", "workspace"],
                    "description": "Inspect empirical reputation for this session's manifest models ('session', default when session_id is set) or all measured models in the workspace ('workspace').",
                }),
            )],
            &[],
        ),
        "session.run_probe" => schema_with(
            session_prop,
            vec![
                (
                    "probe_id",
                    s(
                        "ID of a registered workspace capability probe (mutually optional with probe_key).",
                    ),
                ),
                (
                    "probe_key",
                    s(
                        "Key/slug of a registered workspace capability probe (mutually optional with probe_id).",
                    ),
                ),
                (
                    "model_entry_key",
                    s("Optional model_entry_key from this session's manifest for attribution."),
                ),
                (
                    "wait_ms",
                    i("Optional bounded wait duration in ms for probe completion (default 30000)."),
                ),
            ],
            &[],
        ),
        "git.status" | "git.branch_list" => schema_with(session_prop, vec![], &[]),
        "git.diff" => schema_with(
            session_prop,
            vec![
                (
                    "staged",
                    b("Show staged diff (--cached) instead of unstaged working tree diff."),
                ),
                ("path", s("Optional relative path filter.")),
            ],
            &[],
        ),
        "git.log" => schema_with(
            session_prop,
            vec![
                ("limit", i("Max commits to return (default 10).")),
                ("ref_name", s("Optional branch/tag/commit ref.")),
                ("path", s("Optional relative path filter.")),
            ],
            &[],
        ),
        "git.add" => schema_with(
            session_prop,
            vec![
                ("paths", str_arr("Relative file paths to stage.")),
                (
                    "all_tracked",
                    b("Stage all tracked modified files (git add -u)."),
                ),
            ],
            &[],
        ),
        "git.commit" => schema_with(
            session_prop,
            vec![("message", s("Non-empty Git commit message."))],
            &["message"],
        ),
        "git.branch_create" => schema_with(
            session_prop,
            vec![
                ("branch", s("New branch name.")),
                (
                    "checkout",
                    b("Checkout the new branch immediately (default true)."),
                ),
            ],
            &["branch"],
        ),
        "git.checkout" => schema_with(
            session_prop,
            vec![("branch", s("Existing branch or ref to checkout."))],
            &["branch"],
        ),
        "git.push" => schema_with(
            session_prop,
            vec![
                ("remote", s("Remote name (default 'origin').")),
                ("branch", s("Branch name to push.")),
                ("set_upstream", b("Set upstream tracking (-u).")),
            ],
            &[],
        ),
        "gh.actions_list" | "gh.pr_list" => schema_with(
            session_prop,
            vec![
                ("limit", i("Max items to return.")),
                ("branch", s("Optional branch filter.")),
                ("state", s("Optional state filter.")),
            ],
            &[],
        ),
        "gh.actions_view" | "gh.actions_logs" | "gh.actions_rerun" => schema_with(
            session_prop,
            vec![
                ("run_id", i("GitHub Actions workflow run ID.")),
                (
                    "failed_only",
                    b("For gh.actions_logs/rerun: focus on failed jobs only."),
                ),
            ],
            &["run_id"],
        ),
        "gh.pr_view" => schema_with(
            session_prop,
            vec![("number", i("Pull request number."))],
            &["number"],
        ),
        "gh.pr_create" => schema_with(
            session_prop,
            vec![
                ("title", s("Pull request title.")),
                ("body", s("Pull request description.")),
                ("base", s("Base branch (e.g. 'main').")),
                ("head", s("Head branch.")),
                ("draft", b("Create as draft PR.")),
            ],
            &["title"],
        ),
        "gh.pr_comment" => schema_with(
            session_prop,
            vec![
                ("number", i("Pull request number.")),
                ("body", s("Comment text.")),
            ],
            &["number", "body"],
        ),
        "agent_support.create_issue" => schema_with(
            session_prop,
            vec![
                (
                    "agent_name",
                    s("Name of the reporting AI agent (e.g. 'Antigravity'; max 100 chars)."),
                ),
                (
                    "agent_model",
                    s(
                        "Model identifier of the reporting AI agent (e.g. 'Gemini 4 Neon'; max 120 chars).",
                    ),
                ),
                (
                    "repo",
                    s(
                        "Optional target GitHub repository in 'owner/repo' format (defaults to active workspace 'git remote get-url origin'); must match configured allowed_repos.",
                    ),
                ),
                (
                    "title",
                    s("Concise single-line issue title (max 256 chars)."),
                ),
                (
                    "body",
                    s(
                        "Markdown issue description (max 32 KiB); structured agent attribution metadata is appended automatically.",
                    ),
                ),
                (
                    "labels",
                    str_arr(
                        "Optional list of GitHub issue labels merged with configured default_labels.",
                    ),
                ),
            ],
            &["agent_name", "agent_model", "title", "body"],
        ),
        _ => return None,
    })
}
