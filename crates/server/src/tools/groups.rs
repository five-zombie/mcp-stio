//! MCP Tool Groups (FR-5 / FR-9, `features/mcp-tool-groups.md`): a static registry that maps
//! every built-in tool to exactly one `group.<domain>` facade, the grouped `tools/list`
//! builder, `tools.schema` on-demand introspection, and the pure pre-admission resolver that
//! unwraps a group call into `(canonical_tool_name, normalized_arguments)`.
//!
//! Groups are a routing facade only: after resolution every security gate (scope, workspace
//! tool policy, Policy DSL, quotas, session delegations, `job.start` binary policy) runs against
//! the canonical tool exactly as for a direct call.

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{TOOLS, ToolDef, ToolRuntime, session_id_property_schema, tool_json};

pub const GROUP_PREFIX: &str = "group.";
pub const UPSTREAM_GROUP: &str = "group.upstream";
pub const TOOLS_SCHEMA_TOOL: &str = "tools.schema";
/// Built-in tools published standalone in grouped mode (never wrapped by a group).
pub const UNGROUPED_TOOLS: &[&str] = &["batch.exec", TOOLS_SCHEMA_TOOL];

pub struct ToolGroup {
    pub name: &'static str,
    pub summary: &'static str,
    pub actions: &'static [&'static str],
}

pub const TOOL_GROUPS: &[ToolGroup] = &[
    ToolGroup {
        name: "group.workflow",
        summary: "Guided workflow status, session alias, and user/project profiling.",
        actions: &[
            "workflow.status",
            "session.alias",
            "session.set_manifest",
            "session.set_env_report",
            "session.reputation",
            "session.run_probe",
            "profile.get",
            "profile.set_user",
            "profile.set_project",
            "profile.skip",
            "profile.mark_audit_done",
            "profile.defer_audit",
        ],
    },
    ToolGroup {
        name: "group.plans",
        summary: "Multi-ticket Plan lifecycle and atomic promotion to the Task Board.",
        actions: &[
            "plan.create",
            "plan.update",
            "plan.list",
            "plan.read",
            "plan.validate",
            "plan.promote",
        ],
    },
    ToolGroup {
        name: "group.tickets",
        summary: "Task board tickets, claims, bugfix requests, contracts, notices, and escalation.",
        actions: &[
            "ticket.create",
            "ticket.request",
            "ticket.review_request",
            "ticket.approve_request",
            "ticket.reject_request",
            "ticket.release_ownership",
            "ticket.extend_claim",
            "ticket.set_priority",
            "ticket.claim",
            "ticket.release",
            "ticket.update",
            "ticket.list",
            "ticket.history",
            "ticket.contract",
            "ticket.propose_contract_change",
            "ticket.ref",
            "ticket.read",
            "ticket.check",
            "ticket.notices",
            "ticket.delete",
            "ticket.freeze",
            "escalate_to_architect",
            "dispute.open",
            "dispute.vote",
            "dispute.list",
            "dispute.resolve",
            "dispute.disagree_and_commit",
        ],
    },
    ToolGroup {
        name: "group.files",
        summary: "Read-only workspace file inspection and code search.",
        actions: &["file.read", "file.list", "code.grep"],
    },
    ToolGroup {
        name: "group.editor",
        summary: "Virtual Editor buffers, copy-on-write branches, provenance, and merge.",
        actions: &[
            "buffer.open",
            "buffer.patch",
            "buffer.preview",
            "buffer.commit",
            "buffer.discard",
            "buffer.provenance",
            "buffer.branch",
            "buffer.branch_drop",
            "buffer.branch_promote",
            "virtual.merge",
        ],
    },
    ToolGroup {
        name: "group.symbols",
        summary: "AST symbol navigation and tree-sitter/LSP codemods.",
        actions: &[
            "symbol.list",
            "symbol.find",
            "symbol.references",
            "symbol.hover",
            "symbol.workspace_symbols",
            "symbol.replace",
            "symbol.insert",
            "symbol.rename",
            "symbol.delete",
            "symbol.transform",
        ],
    },
    ToolGroup {
        name: "group.knowledge",
        summary: "Knowledge directory documents and persistent project/global memories.",
        actions: &[
            "knowledge.list",
            "knowledge.read",
            "knowledge.write",
            "knowledge.scaffold",
            "memory.list",
            "memory.read",
            "memory.write",
            "memory.rename",
            "memory.delete",
            "memory.onboarding",
        ],
    },
    ToolGroup {
        name: "group.assets",
        summary: "Read-only workspace raw asset inspection, extraction, video frames, and one-way asset.copy.",
        actions: &[
            "asset.list",
            "asset.meta",
            "asset.read",
            "asset.extract",
            "asset.video_frames",
            "asset.copy",
        ],
    },
    ToolGroup {
        name: "group.jobs",
        summary: "Background jobs and Dashboard-registered command aliases.",
        actions: &[
            "job.start",
            "job.status",
            "job.log",
            "job.wait",
            "job.cancel",
            "job.list",
            "cmd.list",
            "cmd.status",
            "cmd.exec",
            "cmd.kill",
        ],
    },
    ToolGroup {
        name: "group.git",
        summary: "Local workspace Git operations.",
        actions: &[
            "git.status",
            "git.diff",
            "git.log",
            "git.branch_list",
            "git.add",
            "git.commit",
            "git.branch_create",
            "git.checkout",
            "git.push",
        ],
    },
    ToolGroup {
        name: "group.github",
        summary: "GitHub Actions, pull requests, and the Agent Support bot.",
        actions: &[
            "gh.actions_list",
            "gh.actions_view",
            "gh.actions_logs",
            "gh.pr_list",
            "gh.pr_view",
            "gh.actions_rerun",
            "gh.pr_create",
            "gh.pr_comment",
            "agent_support.create_issue",
        ],
    },
    ToolGroup {
        name: "group.web",
        summary: "In-memory external HTTP(S) fetch and same-origin crawl (tools:job; not allowed in batch.exec).",
        actions: &["web.fetch", "web.crawl"],
    },
];

const UPSTREAM_GROUP_SUMMARY: &str =
    "Tools aggregated from upstream MCP servers connected to this workspace.";

/// Find a built-in group by its exact canonical name (`group.<domain>`).
pub fn find_group(name: &str) -> Option<&'static ToolGroup> {
    TOOL_GROUPS.iter().find(|g| g.name == name)
}

/// Same visibility rule as flat `tools/list`: workspace tool policy AND token scope.
fn is_visible(rt: &ToolRuntime, workspace_id: &str, scopes: &[String], tool: &str) -> bool {
    rt.is_tool_allowed(workspace_id, tool)
        && mcp_studio_storage::auth::has_scope(scopes, crate::auth::required_scope(tool))
        && (tool != "asset.copy" || mcp_studio_storage::auth::has_scope(scopes, "knowledges:read"))
}

fn group_input_schema(actions: &[String]) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["session_id", "action"],
        "properties": {
            "session_id": session_id_property_schema(),
            "action": {
                "type": "string",
                "enum": actions,
                "description": "Canonical tool name to execute inside this group."
            },
            "arguments": {
                "type": "object",
                "description": "Parameters for the selected action (call tools.schema for exact fields).",
                "additionalProperties": true
            },
            "idempotency_key": {
                "type": "string",
                "description": "Optional idempotency key forwarded to the target action."
            }
        }
    })
}

fn group_entry(name: &str, summary: &str, actions: Vec<String>) -> Value {
    let description = format!(
        "{summary} Call with 'action' + 'arguments'; use tools.schema for exact argument fields. Actions: {}",
        actions.join(", ")
    );
    json!({
        "name": name,
        "description": description,
        "inputSchema": group_input_schema(&actions),
    })
}

/// Grouped `tools/list`: one entry per group whose filtered action set is non-empty, plus the
/// standalone `batch.exec` / `tools.schema`, plus `group.upstream` when `upstream_tools`
/// (already scope/policy-filtered by the proxy) is non-empty.
pub fn tools_list_json_grouped(
    rt: &ToolRuntime,
    workspace_id: &str,
    scopes: &[String],
    upstream_tools: &[Value],
) -> Value {
    let mut tools: Vec<Value> = Vec::with_capacity(TOOL_GROUPS.len() + UNGROUPED_TOOLS.len() + 1);
    for g in TOOL_GROUPS {
        let actions: Vec<String> = g
            .actions
            .iter()
            .filter(|a| is_visible(rt, workspace_id, scopes, a))
            .map(|a| (*a).to_string())
            .collect();
        if !actions.is_empty() {
            tools.push(group_entry(g.name, g.summary, actions));
        }
    }
    tools.extend(
        TOOLS
            .iter()
            .filter(|t| UNGROUPED_TOOLS.contains(&t.name))
            .filter(|t| is_visible(rt, workspace_id, scopes, t.name))
            .map(tool_json),
    );
    let upstream_actions: Vec<String> = upstream_tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    if !upstream_actions.is_empty() {
        tools.push(group_entry(
            UPSTREAM_GROUP,
            UPSTREAM_GROUP_SUMMARY,
            upstream_actions,
        ));
    }
    json!({ "tools": tools })
}

fn tool_schema_entry(def: &ToolDef) -> Value {
    json!({
        "name": def.name,
        "description": def.description,
        "inputSchema": crate::mcp_guides::tool_input_schema(def.name, session_id_property_schema()),
        "required_scope": crate::auth::required_scope(def.name),
    })
}

fn non_empty_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// `tools.schema`: return the full schema of one tool (`tool`) or of every caller-visible tool
/// in one group (`group`, accepts `group.<domain>` or `<domain>`). Exactly one must be given.
pub fn tools_schema_json(
    rt: &ToolRuntime,
    workspace_id: &str,
    scopes: &[String],
    args: &Value,
    upstream_tools: &[Value],
) -> Result<Value, ToolFailure> {
    match (non_empty_str(args, "group"), non_empty_str(args, "tool")) {
        (Some(_), Some(_)) => Err(ToolFailure::new(
            "invalid_params",
            "pass either 'group' or 'tool', not both",
        )),
        (None, None) => Err(ToolFailure::new(
            "invalid_params",
            "'group' or 'tool' is required",
        )),
        (Some(raw), None) => {
            let full = if raw.starts_with(GROUP_PREFIX) {
                raw.to_string()
            } else {
                format!("{GROUP_PREFIX}{raw}")
            };
            if full == UPSTREAM_GROUP {
                return Ok(json!({ "group": UPSTREAM_GROUP, "tools": upstream_tools }));
            }
            let group = find_group(&full).ok_or_else(|| {
                ToolFailure::new("invalid_params", format!("unknown tool group '{raw}'"))
            })?;
            let tools: Vec<Value> = group
                .actions
                .iter()
                .filter(|a| is_visible(rt, workspace_id, scopes, a))
                .filter_map(|a| TOOLS.iter().find(|d| d.name == *a))
                .map(tool_schema_entry)
                .collect();
            if tools.is_empty() {
                return Err(ToolFailure::new(
                    "tool_denied",
                    format!(
                        "no action in '{}' is allowed for this caller by scope or workspace policy",
                        group.name
                    ),
                ));
            }
            Ok(json!({ "group": group.name, "tools": tools }))
        }
        (None, Some(name)) => {
            if let Some(def) = TOOLS.iter().find(|d| d.name == name) {
                if !is_visible(rt, workspace_id, scopes, def.name) {
                    return Err(ToolFailure::new(
                        "tool_denied",
                        format!("tool '{name}' is not allowed by scope or workspace policy"),
                    ));
                }
                return Ok(tool_schema_entry(def));
            }
            upstream_tools
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
                .cloned()
                .ok_or_else(|| ToolFailure::new("invalid_params", format!("unknown tool '{name}'")))
        }
    }
}

/// Canonical call produced by unwrapping a `group.*` invocation.
#[derive(Debug, PartialEq)]
pub struct GroupInvocation {
    pub group: String,
    pub canonical: String,
    pub arguments: Value,
}

fn session_value(obj: &serde_json::Map<String, Value>) -> Option<&Value> {
    obj.get("session_id").or_else(|| obj.get("session-id"))
}

/// Unwrap `tools/call` on `group_name` with outer `arguments` into the canonical tool call.
///
/// Errors are `invalid_params` messages (JSON-RPC `-32602`): unknown group, missing `action`,
/// nested `group.*` / `batch.exec`, cross-group action, non-object inner `arguments`, or a
/// conflicting inner/outer `session_id`. `is_upstream_action` validates `group.upstream` actions.
pub fn resolve_group_invocation(
    group_name: &str,
    outer: &Value,
    is_upstream_action: impl Fn(&str) -> bool,
) -> Result<GroupInvocation, String> {
    let empty = serde_json::Map::new();
    let outer_obj = match outer {
        Value::Object(o) => o,
        Value::Null => &empty,
        _ => return Err(format!("'{group_name}' arguments must be a JSON object")),
    };
    let action = outer_obj
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("'{group_name}' requires a non-empty string 'action'"))?;
    if action.starts_with(GROUP_PREFIX) || action == "batch.exec" {
        return Err(format!(
            "action '{action}' cannot be invoked through '{group_name}' (nested group.* / batch.exec is not allowed)"
        ));
    }
    let belongs = if group_name == UPSTREAM_GROUP {
        is_upstream_action(action)
    } else {
        let group =
            find_group(group_name).ok_or_else(|| format!("unknown tool group '{group_name}'"))?;
        group.actions.contains(&action)
    };
    if !belongs {
        return Err(format!(
            "action '{action}' does not belong to '{group_name}'"
        ));
    }

    let mut inner = match outer_obj.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(o)) => o.clone(),
        Some(_) => return Err(format!("'{group_name}' 'arguments' must be a JSON object")),
    };
    if let Some(outer_sid) = session_value(outer_obj) {
        match session_value(&inner) {
            Some(inner_sid) if inner_sid != outer_sid => {
                return Err(
                    "session_id_conflict: outer and inner 'session_id' differ; pass it once"
                        .to_string(),
                );
            }
            Some(_) => {}
            None => {
                inner.insert("session_id".to_string(), outer_sid.clone());
            }
        }
    }
    if let Some(key) = outer_obj.get("idempotency_key")
        && !inner.contains_key("idempotency_key")
    {
        inner.insert("idempotency_key".to_string(), key.clone());
    }

    Ok(GroupInvocation {
        group: group_name.to_string(),
        canonical: action.to_string(),
        arguments: Value::Object(inner),
    })
}

/// First `batch.exec` step whose `name` is a `group.*` facade (steps must be canonical).
pub fn first_group_batch_step(batch_args: Option<&Value>) -> Option<String> {
    batch_args?
        .get("steps")?
        .as_array()?
        .iter()
        .filter_map(|s| s.get("name").and_then(Value::as_str).map(str::trim))
        .find(|n| n.starts_with(GROUP_PREFIX))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn runtime() -> Arc<ToolRuntime> {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-groups-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        ToolRuntime::new(db, 60_000)
    }

    fn all_scopes() -> Vec<String> {
        mcp_studio_storage::auth::ALLOWED_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn names(list: &Value) -> Vec<String> {
        list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }

    fn actions_of(list: &Value, group: &str) -> Vec<String> {
        list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == group)
            .map(|t| {
                t["inputSchema"]["properties"]["action"]["enum"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a.as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn every_registered_tool_maps_to_exactly_one_group() {
        for def in TOOLS.iter().filter(|d| !UNGROUPED_TOOLS.contains(&d.name)) {
            let owners: Vec<&str> = TOOL_GROUPS
                .iter()
                .filter(|g| g.actions.contains(&def.name))
                .map(|g| g.name)
                .collect();
            assert_eq!(owners.len(), 1, "tool '{}' owners: {owners:?}", def.name);
        }
    }

    #[test]
    fn every_group_action_is_a_registered_canonical_tool() {
        let mut seen = std::collections::HashSet::new();
        for g in TOOL_GROUPS {
            assert!(g.name.starts_with(GROUP_PREFIX), "{}", g.name);
            assert_ne!(g.name, UPSTREAM_GROUP);
            for a in g.actions {
                assert!(seen.insert(*a), "duplicate action '{a}'");
                assert!(!UNGROUPED_TOOLS.contains(a), "'{a}' must stay ungrouped");
                assert!(TOOLS.iter().any(|d| d.name == *a), "'{a}' is not in TOOLS");
            }
        }
        assert_eq!(TOOL_GROUPS.len(), 12);
        assert_eq!(seen.len(), TOOLS.len() - UNGROUPED_TOOLS.len());
        for t in UNGROUPED_TOOLS {
            assert!(TOOLS.iter().any(|d| d.name == *t), "'{t}' is not in TOOLS");
        }
    }

    #[test]
    fn grouped_list_with_full_scope_exposes_fourteen_tools() {
        let rt = runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let list = tools_list_json_grouped(&rt, ws, &all_scopes(), &[]);
        let n = names(&list);
        assert_eq!(n.len(), 14, "{n:?}");
        assert!(n.contains(&"batch.exec".to_string()));
        assert!(n.contains(&"tools.schema".to_string()));
        assert!(!n.contains(&UPSTREAM_GROUP.to_string()));
        assert_eq!(actions_of(&list, "group.tickets").len(), 27);
    }

    #[test]
    fn grouped_list_filters_actions_by_scope_and_policy() {
        let rt = runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let list = tools_list_json_grouped(&rt, ws, &["tickets:read".to_string()], &[]);
        let n = names(&list);
        assert!(!n.contains(&"group.git".to_string()), "{n:?}");
        assert!(!n.contains(&"group.editor".to_string()), "{n:?}");
        let ticket_actions = actions_of(&list, "group.tickets");
        assert!(ticket_actions.contains(&"ticket.list".to_string()));
        assert!(!ticket_actions.contains(&"ticket.claim".to_string()));
        assert!(!ticket_actions.contains(&"ticket.create".to_string()));

        rt.set_tool_policy(
            ws,
            mcp_studio_core::policy::ToolPolicy {
                allowlist: None,
                denylist: ["file.read", "file.list", "code.grep"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            },
        );
        let denied = tools_list_json_grouped(&rt, ws, &all_scopes(), &[]);
        assert!(!names(&denied).contains(&"group.files".to_string()));
    }

    #[test]
    fn grouped_list_adds_upstream_group_only_when_upstream_tools_exist() {
        let rt = runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let upstream =
            vec![json!({ "name": "docs.search", "description": "d", "inputSchema": {} })];
        let list = tools_list_json_grouped(&rt, ws, &all_scopes(), &upstream);
        assert_eq!(names(&list).len(), 15);
        assert_eq!(actions_of(&list, UPSTREAM_GROUP), vec!["docs.search"]);
    }

    #[test]
    fn tools_schema_returns_tool_group_and_denials() {
        let rt = runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        let scopes = all_scopes();
        let one =
            tools_schema_json(&rt, ws, &scopes, &json!({ "tool": "ticket.create" }), &[]).unwrap();
        assert_eq!(one["name"], "ticket.create");
        assert_eq!(one["required_scope"], "tickets:write");
        assert!(one["inputSchema"]["properties"]["files"].is_object());

        let grp = tools_schema_json(&rt, ws, &scopes, &json!({ "group": "editor" }), &[]).unwrap();
        assert_eq!(grp["group"], "group.editor");
        assert_eq!(grp["tools"].as_array().unwrap().len(), 10);

        let both = tools_schema_json(
            &rt,
            ws,
            &scopes,
            &json!({ "group": "editor", "tool": "buffer.open" }),
            &[],
        )
        .unwrap_err();
        assert_eq!(both.code, "invalid_params");
        let none = tools_schema_json(&rt, ws, &scopes, &json!({}), &[]).unwrap_err();
        assert_eq!(none.code, "invalid_params");

        let limited = vec!["tickets:read".to_string()];
        let denied =
            tools_schema_json(&rt, ws, &limited, &json!({ "tool": "git.push" }), &[]).unwrap_err();
        assert_eq!(denied.code, "tool_denied");
        let denied_group =
            tools_schema_json(&rt, ws, &limited, &json!({ "group": "group.git" }), &[])
                .unwrap_err();
        assert_eq!(denied_group.code, "tool_denied");
        let unknown =
            tools_schema_json(&rt, ws, &scopes, &json!({ "tool": "nope.tool" }), &[]).unwrap_err();
        assert_eq!(unknown.code, "invalid_params");
    }

    #[test]
    fn resolve_unwraps_and_normalizes_arguments() {
        let sid = "550e8400-e29b-41d4-a716-446655440000";
        let inv = resolve_group_invocation(
            "group.tickets",
            &json!({
                "session_id": sid,
                "action": "ticket.claim",
                "arguments": { "ticket_id": "t_1" },
                "idempotency_key": "k1"
            }),
            |_| false,
        )
        .unwrap();
        assert_eq!(inv.canonical, "ticket.claim");
        assert_eq!(inv.group, "group.tickets");
        assert_eq!(
            inv.arguments,
            json!({ "ticket_id": "t_1", "session_id": sid, "idempotency_key": "k1" })
        );

        let defaulted =
            resolve_group_invocation("group.files", &json!({ "action": "file.list" }), |_| false)
                .unwrap();
        assert_eq!(defaulted.arguments, json!({}));
    }

    #[test]
    fn resolve_rejects_invalid_group_calls() {
        let cross = resolve_group_invocation(
            "group.files",
            &json!({ "session_id": null, "action": "git.push" }),
            |_| false,
        )
        .unwrap_err();
        assert!(
            cross.contains("does not belong to 'group.files'"),
            "{cross}"
        );

        for nested in ["group.tickets", "batch.exec"] {
            let err =
                resolve_group_invocation("group.tickets", &json!({ "action": nested }), |_| false)
                    .unwrap_err();
            assert!(err.contains("not allowed"), "{err}");
        }

        let conflict = resolve_group_invocation(
            "group.tickets",
            &json!({
                "session_id": "550e8400-e29b-41d4-a716-446655440000",
                "action": "ticket.list",
                "arguments": { "session_id": "650e8400-e29b-41d4-a716-446655440000" }
            }),
            |_| false,
        )
        .unwrap_err();
        assert!(conflict.starts_with("session_id_conflict"), "{conflict}");

        let bad_args = resolve_group_invocation(
            "group.tickets",
            &json!({ "action": "ticket.list", "arguments": "x" }),
            |_| false,
        )
        .unwrap_err();
        assert!(bad_args.contains("must be a JSON object"), "{bad_args}");

        assert!(resolve_group_invocation("group.tickets", &json!({}), |_| false).is_err());
        assert!(
            resolve_group_invocation("group.nope", &json!({ "action": "ticket.list" }), |_| false)
                .unwrap_err()
                .contains("unknown tool group")
        );
    }

    #[test]
    fn resolve_upstream_uses_upstream_membership() {
        let ok = resolve_group_invocation(
            UPSTREAM_GROUP,
            &json!({ "action": "docs.search", "arguments": { "q": "x" } }),
            |a| a == "docs.search",
        )
        .unwrap();
        assert_eq!(ok.canonical, "docs.search");
        assert!(
            resolve_group_invocation(UPSTREAM_GROUP, &json!({ "action": "ticket.list" }), |_| {
                false
            })
            .is_err()
        );
    }

    #[test]
    fn batch_group_steps_are_detected() {
        let args = json!({ "steps": [ { "name": "ticket.list" }, { "name": "group.git" } ] });
        assert_eq!(
            first_group_batch_step(Some(&args)).as_deref(),
            Some("group.git")
        );
        let clean = json!({ "steps": [ { "name": "ticket.list" } ] });
        assert_eq!(first_group_batch_step(Some(&clean)), None);
    }
}
