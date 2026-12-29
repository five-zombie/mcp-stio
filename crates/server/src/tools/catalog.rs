//! Tool catalog definitions, schema rendering, and `tools/list` filtering.

use std::sync::Arc;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::ToolRuntime;

/// Returns true when the tool mutates ticket lifecycle (`ticket.create`, `ticket.delete`,
/// `ticket.freeze`) or plan lifecycle (`plan.create`, `plan.update`, `plan.promote`) and therefore
/// requires explicit per-session delegation from the workspace Connected Sessions panel.
pub fn requires_ticket_create_delegation(tool: &str) -> bool {
    matches!(
        tool,
        "ticket.create"
            | "ticket.delete"
            | "ticket.freeze"
            | "ticket.review_request"
            | "ticket.approve_request"
            | "ticket.reject_request"
            | "ticket.release_ownership"
            | "ticket.set_priority"
            | "dispute.resolve"
            | "dispute.disagree_and_commit"
            | "plan.create"
            | "plan.update"
            | "plan.promote"
    )
}

/// Registry: tools exposed through `tools/list` (Phase 1 = ticket domain).
pub const TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "workflow.status",
        description: "Inspect the workspace guided workflow stage (profile_onboarding, bootstrap_knowledge, planning, execution, review_and_sync), Tier 0-3 <knowledge_dir>/ completeness, active profile & audit_due state, active plans, ready tickets, and next recommended action (D32/D41).",
    },
    ToolDef {
        name: "profile.get",
        description: "Read the active combined Global User Profile (SQLite) and Project Profile (<knowledge_dir>/project-profile.md), compact constitution digest, audit_due status, audit skill recommendations, and onboarding_instructions when profiling is incomplete. If onboarding_instructions.required is true, follow it strictly: ask ONE question per turn, never bulk-dump a form, and never pre-fill from external memory (D41).",
    },
    ToolDef {
        name: "profile.set_user",
        description: "Create or update the singleton Global User Profile in SQLite (role, engineering_maturity, autonomy_level, tradeoff_bias, communication_style, pushback_level, negative_constraints; never written to git repos). STRICT GATEKEEPER RULE: NEVER pre-fill or guess fields from external memory/instructions without interviewing the user first, and NEVER bulk-dump all questions at once—ask ONE question per turn, summarize, and get explicit user confirmation before calling (D41).",
    },
    ToolDef {
        name: "profile.set_project",
        description: "Create or update Tier 0 <knowledge_dir>/project-profile.md with structured YAML frontmatter, auto-sync map.json & README.md, optionally record offline-safe audit skills, and return phase recalibration hints. STRICT GATEKEEPER RULE: NEVER bulk-dump all project profile questions/fields at once or assume answers—interview ONE question per turn, summarize for explicit confirmation, and call only with user_confirmed=true and confidence_score>=80 (D41).",
    },
    ToolDef {
        name: "profile.skip",
        description: "Persistently decline/skip (or re-enable with skipped=false) user and/or project profiling. When skipped=true, requires exact user confirmation phrase ('yes, skip user-profiling', 'yes, skip project-profiling', or 'yes, skip profiling') — never skip without asking the user first.",
    },
    ToolDef {
        name: "profile.mark_audit_done",
        description: "Reset the server-side workspace audit change counter after completing an audit pass (D41).",
    },
    ToolDef {
        name: "profile.defer_audit",
        description: "Temporarily defer audit_due for a bounded number of changes (1..=25) during a lead-acknowledged fix wave, or clear an active deferral.",
    },
    ToolDef {
        name: "plan.create",
        description: "Create a multi-ticket Plan (sprint, milestone, epic, hotfix) with milestones and draft_tickets before promoting to the Task Board (D32).",
    },
    ToolDef {
        name: "plan.update",
        description: "Update a draft or ready Plan (title, goal, kind, knowledge_refs, milestones, draft_tickets; resets operator approval, D32).",
    },
    ToolDef {
        name: "plan.list",
        description: "List Plans in the workspace with optional status/kind filters and ticket completion progress (D32).",
    },
    ToolDef {
        name: "plan.read",
        description: "Read full details of a Plan including milestones, draft_tickets, approval state, and promoted tickets (D32).",
    },
    ToolDef {
        name: "plan.validate",
        description: "Run dry-run readiness gate validation on a Plan (knowledge_refs, DAG dependencies, and cross-ticket D31 manifest checks) without creating tickets (D32).",
    },
    ToolDef {
        name: "plan.promote",
        description: "Atomically promote a validated Plan into N real tickets + ticket_dependencies in one SQLite transaction (enforces require_plan_approval when enabled, D32).",
    },
    ToolDef {
        name: "ticket.create",
        description: "Create a single ticket with a declarative files manifest (op/path/symbol) and knowledge_refs. Use plan.create -> plan.promote for multi-ticket sprints or milestones.",
    },
    ToolDef {
        name: "ticket.request",
        description: "Worker bugfix request without ticket.create delegation (D40/I2-C.4): requires reason, knowledge_refs, files manifest (path/symbol), and urgency ('normal' unlimited | 'emergency' max 5 active/session with 3-minute lead review window).",
    },
    ToolDef {
        name: "ticket.review_request",
        description: "Lead Planner marks a 'requested' ticket as 'under_review' (or resumes back to 'requested' with resume=true), pausing the emergency auto-escalation timer while evaluating.",
    },
    ToolDef {
        name: "ticket.approve_request",
        description: "Lead Planner approves a 'requested', 'under_review', or 'emergency' ticket into 'open' (optionally open_to_others=true to clear created_by_session_id and release locks, D40/I2-C.1).",
    },
    ToolDef {
        name: "ticket.reject_request",
        description: "Lead Planner rejects a 'requested' or 'under_review' bugfix ticket into 'cancelled' with a mandatory reason and notifies the creator session (D40).",
    },
    ToolDef {
        name: "ticket.release_ownership",
        description: "Lead Planner clears created_by_session_id and opens a creator-locked requested/under_review/emergency/open ticket to all workers (D40).",
    },
    ToolDef {
        name: "ticket.extend_claim",
        description: "Extend a held or active ticket claim window (allowed once per claim for workers, max 10 minutes = 600000 ms; Lead Planner may also extend a specific ticket deadline).",
    },
    ToolDef {
        name: "ticket.set_priority",
        description: "Lead Planner steers an unclaimed/open ticket to a specific worker session (priority_session_id) so workflow.status surfaces it in my_priority and prevents lost claim races.",
    },
    ToolDef {
        name: "ticket.claim",
        description: "Atomically claim a ticket by an agent.",
    },
    ToolDef {
        name: "ticket.release",
        description: "Release a ticket claim with a reason.",
    },
    ToolDef {
        name: "ticket.update",
        description: "Transition the ticket state (validated against the transition table; commit = review, base_versions required).",
    },
    ToolDef {
        name: "ticket.list",
        description: "List tickets matching the state filter.",
    },
    ToolDef {
        name: "ticket.history",
        description: "Ticket transition history from the audit log.",
    },
    ToolDef {
        name: "ticket.contract",
        description: "Set/update a symbol contract (bumps plan_version, triggers propagation).",
    },
    ToolDef {
        name: "ticket.propose_contract_change",
        description: "Propose a public contract revision (budget-limited, D24).",
    },
    ToolDef {
        name: "ticket.ref",
        description: "Mark usage of a symbol from another ticket.",
    },
    ToolDef {
        name: "ticket.read",
        description: "Read another ticket's plan + record a read-edge + ack notices.",
    },
    ToolDef {
        name: "ticket.check",
        description: "Check pending notices, reference staleness, and optional structured compiler/linter diagnostics (auto|cargo|tsc|ruff|go; with optional background go test integration).",
    },
    ToolDef {
        name: "ticket.notices",
        description: "List pending notices for the agent.",
    },
    ToolDef {
        name: "ticket.delete",
        description: "Explicitly delete a ticket with a required reason; syncs status & reason to <knowledge_dir>/ and audit_log (D27).",
    },
    ToolDef {
        name: "ticket.freeze",
        description: "Planner freezes the ticket plan (audited).",
    },
    ToolDef {
        name: "escalate_to_architect",
        description: "Escalate a contract conflict to the planner/parent ticket.",
    },
    ToolDef {
        name: "dispute.open",
        description: "Open an evidence-backed dispute on a verifiable claim (freezes only subject_ticket_id via claim_hold_at + active_dispute_id, F39).",
    },
    ToolDef {
        name: "dispute.vote",
        description: "Cast one evidence-weighted ballot on an open/voting dispute (server computes role, author exclusion, and F38 reputation weight, F39).",
    },
    ToolDef {
        name: "dispute.list",
        description: "List workspace disputes with votes, tally, and durable catch-up governance events (since_ts / last_seen_id, R5 / F39).",
    },
    ToolDef {
        name: "dispute.resolve",
        description: "Lead-gated dispute evaluation/resolution (cannot bypass active voting window prior to voting_closes_at; use disagree_and_commit for urgent unblocks, F39).",
    },
    ToolDef {
        name: "dispute.disagree_and_commit",
        description: "Lead-gated time-sensitive dispute resolution (final=false, immediately unfreezes ticket, reopenable with new contradicting evidence, F39).",
    },
    ToolDef {
        name: "file.read",
        description: "Read a workspace file (read-only, tools:read) in full, line-range ('range'), or streamable byte-cursor ('chunk') mode; respects workspace read exclusions and .gitignore (AUD-17).",
    },
    ToolDef {
        name: "file.list",
        description: "List files and directories inside the workspace project_dir (read-only, tools:read) with recursion, depth/glob filters, pagination, and read exclusions (AUD-17).",
    },
    ToolDef {
        name: "code.grep",
        description: "Search text or regex across workspace source files (read-only, tools:read) with context lines and read exclusions (AUD-17).",
    },
    ToolDef {
        name: "buffer.open",
        description: "Open a virtual editor buffer for an existing or new project source file under virtual:write (optional expires_in_ms, default 10 min / max 30 min, auto-renews; <knowledge_dir>/ is forbidden — use knowledge.* tools instead, D28/AUD-17).",
    },
    ToolDef {
        name: "buffer.patch",
        description: "Apply a byte-range, snippet-anchored, or whole-file replace ('mode: replace' or omitting start/end) patch to an open virtual buffer (guards against accidental start=0, end=0 prepends on non-empty update buffers).",
    },
    ToolDef {
        name: "buffer.preview",
        description: "Preview materialized virtual buffer contents without writing to disk.",
    },
    ToolDef {
        name: "buffer.commit",
        description: "Atomically commit an active ticket buffer with mandatory concrete comment after syntax preflight, optional LSP check_diagnostics, SRP gate, and split-aware Commit Parity Gate; reports excluded pending tickets.",
    },
    ToolDef {
        name: "buffer.discard",
        description: "Discard an open virtual buffer and release its ticket locks.",
    },
    ToolDef {
        name: "buffer.provenance",
        description: "Inspect per-file edit provenance history (diffs & hashes) or selectively revert a committed change.",
    },
    ToolDef {
        name: "buffer.branch",
        description: "Create an isolated Copy-on-Write (CoW) virtual branch from an active ticket buffer (virtual:write, T-10.2).",
    },
    ToolDef {
        name: "buffer.branch_drop",
        description: "Drop a CoW virtual branch and discard its RAM/journal state without residue (virtual:write, T-10.2).",
    },
    ToolDef {
        name: "buffer.branch_promote",
        description: "Promote a CoW virtual branch into the ticket's primary virtual buffer (virtual:write, T-10.2).",
    },
    ToolDef {
        name: "virtual.merge",
        description: "Merge ready active ticket buffers with mandatory commit comment(s) and Commit Parity Gate while excluding pending tickets (reported in excluded_pending, D28).",
    },
    ToolDef {
        name: "symbol.list",
        description: "List symbols in a workspace file using configured LSP/tree-sitter resolution, bounded by symbol_info_budget (T-10.1).",
    },
    ToolDef {
        name: "symbol.find",
        description: "Find a symbol definition in a workspace file using configured LSP/tree-sitter resolution (T-10.1).",
    },
    ToolDef {
        name: "symbol.references",
        description: "Find all references to a symbol in a workspace file (T-10.1).",
    },
    ToolDef {
        name: "symbol.hover",
        description: "Get LSP hover documentation and type info for a symbol or 0-based position in a workspace file (requires lsp_exec delegation per D44, T-SH.15).",
    },
    ToolDef {
        name: "symbol.workspace_symbols",
        description: "Search symbols across the workspace via LSP workspace/symbol (requires lsp_exec delegation per D44, T-SH.15).",
    },
    ToolDef {
        name: "symbol.replace",
        description: "Replace an AST symbol in an open virtual buffer (virtual:write).",
    },
    ToolDef {
        name: "symbol.insert",
        description: "Insert code before or after an AST symbol in an open virtual buffer (virtual:write).",
    },
    ToolDef {
        name: "symbol.rename",
        description: "Rename an AST symbol and all references in an open virtual buffer (virtual:write).",
    },
    ToolDef {
        name: "symbol.delete",
        description: "Delete an unreferenced AST symbol in an open virtual buffer (virtual:write).",
    },
    ToolDef {
        name: "symbol.transform",
        description: "Declarative tree-sitter S-expression AST codemod with @capture templates, where predicates, preview=true dry-run, and CoW Virtual Editor writes (virtual:write, AUD-16).",
    },
    ToolDef {
        name: "batch.exec",
        description: "Execute an ordered sequence of MCP tool steps in a single request (supports return_only_final to minimize context, T-10.3).",
    },
    ToolDef {
        name: "tools.schema",
        description: "Return the full inputSchema and description of one tool ('tool') or of every tool you may call in one group ('group', e.g. 'group.editor' or 'editor') on demand (tools:read).",
    },
    ToolDef {
        name: "knowledge.list",
        description: "List documents under the workspace <knowledge_dir>/ directory (knowledges:read).",
    },
    ToolDef {
        name: "knowledge.read",
        description: "Read a document under the workspace <knowledge_dir>/ directory (knowledges:read).",
    },
    ToolDef {
        name: "knowledge.write",
        description: "Write or append a document under the workspace <knowledge_dir>/ directory (knowledges:write).",
    },
    ToolDef {
        name: "knowledge.scaffold",
        description: "Bootstrap 3-Tier <knowledge_dir>/ documentation templates (preset: minimal | full | feature) idempotently under knowledges:write + session delegation (D32).",
    },
    ToolDef {
        name: "memory.list",
        description: "List persistent project/global Markdown memories (FR-10, knowledges:read).",
    },
    ToolDef {
        name: "memory.read",
        description: "Read a persistent project/global Markdown memory by name (FR-10, knowledges:read).",
    },
    ToolDef {
        name: "memory.write",
        description: "Create or update a persistent project/global Markdown memory (FR-10, knowledges:write + delegation).",
    },
    ToolDef {
        name: "memory.rename",
        description: "Atomically rename a memory and rewrite `mem:<name>` links in mutable memories (FR-10, knowledges:write + delegation).",
    },
    ToolDef {
        name: "memory.delete",
        description: "Delete a mutable project/global Markdown memory (FR-10, knowledges:write + delegation).",
    },
    ToolDef {
        name: "memory.onboarding",
        description: "Record project build/test onboarding notes idempotently once per workspace (FR-10, knowledges:write + delegation).",
    },
    ToolDef {
        name: "asset.list",
        description: "List workspace raw assets under <knowledge_dir>/raw-assets/ with quota summary and host extractor availability (knowledges:read).",
    },
    ToolDef {
        name: "asset.meta",
        description: "Inspect metadata (MIME, size, SHA-256, and optional ffprobe video info) for a raw asset (knowledges:read).",
    },
    ToolDef {
        name: "asset.read",
        description: "Read a raw asset: native MCP image block for images/, paginated UTF-8 text for svgs/html/text raws, or guidance for docs/videos (knowledges:read).",
    },
    ToolDef {
        name: "asset.extract",
        description: "Extract structured text or metadata from PDF (pdftotext), OOXML/ODF documents, RTF, text, or video (ffprobe) with graceful fallback (knowledges:read).",
    },
    ToolDef {
        name: "asset.video_frames",
        description: "Sample up to 6 preview frames from a video asset using optional host ffmpeg and return native MCP image blocks (knowledges:read).",
    },
    ToolDef {
        name: "asset.copy",
        description: "Stream-copy one raw asset one-way into the workspace source tree under an active ticket manifest and QuiesceGate (virtual:write + knowledges:read).",
    },
    ToolDef {
        name: "job.start",
        description: "Run a long command/verification in the background; return a job_id quickly + a completion notice when done (A9).",
    },
    ToolDef {
        name: "job.status",
        description: "Check the status, heartbeat, exit_code, and latest output tail of a background job.",
    },
    ToolDef {
        name: "job.log",
        description: "Read paginated output log chunks (offset/limit cursor) of a background job without truncation.",
    },
    ToolDef {
        name: "job.wait",
        description: "Wait for a background job to finish within max_wait_ms (returns a heartbeat if it is still running).",
    },
    ToolDef {
        name: "job.cancel",
        description: "Safely cancel an active background job (kill + wait, no zombie process).",
    },
    ToolDef {
        name: "job.list",
        description: "List background jobs in the active workspace (optional status filter).",
    },
    ToolDef {
        name: "cmd.list",
        description: "List Dashboard-registered workspace command aliases and their live running status (tools:read).",
    },
    ToolDef {
        name: "cmd.status",
        description: "Inspect status, PID, exit code, and live output tail of a Dashboard-registered command alias (tools:read).",
    },
    ToolDef {
        name: "cmd.exec",
        description: "Start or restart a Dashboard-registered workspace command strictly by alias (e.g. 'dev', 'air', 'build'; tools:job).",
    },
    ToolDef {
        name: "cmd.kill",
        description: "Cleanly stop a running Dashboard-registered workspace command and its entire process group by alias (tools:job).",
    },
    ToolDef {
        name: "session.alias",
        description: "Set or rename a human-friendly alias (e.g. 'Planner') for the current active agent session (D29).",
    },
    ToolDef {
        name: "session.set_manifest",
        description: "Register concrete model entries and optional available_window for this session; verified_on_prem is always recomputed server-side from workspace_capability_policy (F37).",
    },
    ToolDef {
        name: "session.set_env_report",
        description: "Report environment capabilities (e.g. mlock, gpu, credentials tags) and optional available_window for this session (F37).",
    },
    ToolDef {
        name: "session.reputation",
        description: "Inspect empirical model reputation (acceptance rate, cold-start, stale decay, derived_tier) for this session's manifest or the entire workspace (F38).",
    },
    ToolDef {
        name: "session.run_probe",
        description: "Run a Dashboard-registered bounded capability probe command for this session before claiming high-stakes require_probe tickets (F40; tools:job).",
    },
    ToolDef {
        name: "git.status",
        description: "Inspect repository branch, upstream, and staged/unstaged/untracked changes under git:read (D33).",
    },
    ToolDef {
        name: "git.diff",
        description: "Show unstaged or staged Git diff (optional path filter, bounded output) under git:read (D33).",
    },
    ToolDef {
        name: "git.log",
        description: "Show recent Git commits (optional ref/path/limit) under git:read (D33).",
    },
    ToolDef {
        name: "git.branch_list",
        description: "List Git branches and tracking status under git:read (D33).",
    },
    ToolDef {
        name: "git.add",
        description: "Stage specific safe relative paths (or all_tracked=true) in Git under git:write (D33).",
    },
    ToolDef {
        name: "git.commit",
        description: "Commit staged changes with a non-empty message under git:write (rejects empty index, D33).",
    },
    ToolDef {
        name: "git.branch_create",
        description: "Create a new Git branch (optionally checkout) under git:write (D33).",
    },
    ToolDef {
        name: "git.checkout",
        description: "Checkout a Git branch or ref under git:write (rejects force/discard flags, D33).",
    },
    ToolDef {
        name: "git.push",
        description: "Push branch to remote under git:write (blocks force-push and protected main/master by default, D33).",
    },
    ToolDef {
        name: "gh.actions_list",
        description: "List recent GitHub Actions workflow runs via gh CLI under gh:read (D33).",
    },
    ToolDef {
        name: "gh.actions_view",
        description: "View details and jobs for a GitHub Actions workflow run via gh CLI under gh:read (D33).",
    },
    ToolDef {
        name: "gh.actions_logs",
        description: "Read bounded logs for a GitHub Actions workflow run or job via gh CLI under gh:read (D33).",
    },
    ToolDef {
        name: "gh.pr_list",
        description: "List GitHub pull requests via gh CLI under gh:read (D33).",
    },
    ToolDef {
        name: "gh.pr_view",
        description: "View details of a GitHub pull request via gh CLI under gh:read (D33).",
    },
    ToolDef {
        name: "gh.actions_rerun",
        description: "Re-run a GitHub Actions workflow run via gh CLI under gh:write (audited, D33).",
    },
    ToolDef {
        name: "gh.pr_create",
        description: "Create a GitHub pull request via gh CLI under gh:write (audited, D33).",
    },
    ToolDef {
        name: "gh.pr_comment",
        description: "Comment on a GitHub pull request via gh CLI under gh:write (audited, D33).",
    },
    ToolDef {
        name: "agent_support.create_issue",
        description: "Create a GitHub issue on an allowlisted repository via the configured GitHub App bot identity (<app-slug>[bot]) with structured agent attribution metadata (gh:write, audited).",
    },
    ToolDef {
        name: "web.fetch",
        description: "Fetch an external HTTP(S) URL purely in memory (GET/HEAD only, 10s deadline, text slice or raster image up to 1 MiB, public GitHub blob -> raw). Requires tools:job (note: tools:job also allows job.start/cmd.exec/session.run_probe). Not allowed inside batch.exec (F46).",
    },
    ToolDef {
        name: "web.crawl",
        description: "Crawl a same-origin website purely in memory via BFS (70s total deadline, min(10s, remaining) per request, default max_depth=2/max_pages=10, partial results on deadline). Requires tools:job (note: tools:job also allows job.start/cmd.exec/session.run_probe). Not allowed inside batch.exec (F46).",
    },
];

pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
}

/// Async wrapper for axum handlers (default workspace).
#[cfg(test)]
pub async fn call_agent(
    rt: &Arc<ToolRuntime>,
    agent_id: &str,
    params: &Value,
) -> Result<Value, ToolFailure> {
    rt.call(agent_id, params).await
}

/// Async wrapper for axum handlers with workspace & active session isolation (D29 / T-9.9).
pub async fn call_agent_in_workspace_with_session(
    rt: &Arc<ToolRuntime>,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
    params: &Value,
) -> Result<Value, ToolFailure> {
    rt.call_in_workspace_with_session(workspace_id, agent_id, session_id, params)
        .await
}

/// `tools/list` filtered by token scope (F3c) and workspace tool policy (F3b):
/// tools outside the scope or policy are never visible (mcp-protocol.md §8).
pub fn tools_list_json_filtered(rt: &ToolRuntime, workspace_id: &str, scopes: &[String]) -> Value {
    json!({
        "tools": TOOLS.iter()
            .filter(|t| {
                rt.is_tool_allowed(workspace_id, t.name)
                    && mcp_studio_storage::auth::has_scope(
                        scopes,
                        crate::auth::required_scope(t.name),
                    )
                    && (t.name != "asset.copy"
                        || mcp_studio_storage::auth::has_scope(scopes, "knowledges:read"))
            })
            .map(tool_json)
            .collect::<Vec<_>>()
    })
}

pub(crate) fn session_id_property_schema() -> Value {
    json!({
        "type": ["string", "null"],
        "description": "Recommended persistent MCP session UUID in request body (strictly takes precedence over Mcp-Session-Id header). Pass null ONLY on your first tool call to claim a server-issued UUID; thereafter ALWAYS pass the exact session_id returned by the server (never invent random UUIDs)."
    })
}

pub(super) fn tool_json(t: &ToolDef) -> Value {
    json!({
        "name": t.name,
        "description": t.description,
        "inputSchema": crate::mcp_guides::tool_input_schema(t.name, session_id_property_schema())
    })
}
