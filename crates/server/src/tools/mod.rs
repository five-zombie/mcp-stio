//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), ticket dispatcher
//! (T-1.5), live plan (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use mcp_studio_core::policy::ToolPolicy;
use mcp_studio_core::queue::{Job, Queue, QueueConfig, ToolFailure};
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
#[cfg(test)]
use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
use mcp_studio_storage::tickets::TicketError;

mod agent_support;
mod assets;
mod batch;
mod commands;
mod editor;
mod git;
pub mod groups;
mod knowledge_memory;
mod plans;
mod profile;
mod readonly;
#[cfg(test)]
mod tests;
mod workflow;

pub type EscalatedEmergency = mcp_studio_storage::tickets::EscalatedEmergency;
pub type ControlReclaimHook =
    Arc<dyn Fn(mcp_studio_core::resources::PressureLevel, i64, bool) -> u64 + Send + Sync>;
pub type ContractEventHook = Arc<dyn Fn(&str, Value) + Send + Sync>;
pub type JanitorTickEvents = (u32, u32, Vec<EscalatedEmergency>);
pub type JanitorFullTick = (
    u32,
    u32,
    Vec<EscalatedEmergency>,
    Vec<mcp_studio_storage::disputes::DisputeTallyResult>,
);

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
        description: "Atomically commit an active ticket buffer after syntax preflight (overridable via skip_syntax_preflight) and optional LSP check_diagnostics; reports excluded pending tickets.",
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
        description: "Merge all ready active ticket buffers while excluding pending tickets (reported in excluded_pending, D28).",
    },
    ToolDef {
        name: "symbol.list",
        description: "List symbols in a workspace file using knl-view-first (when installed) with tree-sitter fallback, bounded by symbol_info_budget (T-10.1).",
    },
    ToolDef {
        name: "symbol.find",
        description: "Find a symbol definition and optional knl-view graph lineage in a workspace file (T-10.1).",
    },
    ToolDef {
        name: "symbol.references",
        description: "Find all references to a symbol in a workspace file (T-10.1).",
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

fn tool_json(t: &ToolDef) -> Value {
    json!({
        "name": t.name,
        "description": t.description,
        "inputSchema": crate::mcp_guides::tool_input_schema(t.name, session_id_property_schema())
    })
}

/// Basic telemetry (T-1.7).
#[derive(Default)]
pub struct Metrics {
    pub tools_total: AtomicU64,
    pub tools_succeeded: AtomicU64,
    pub tools_failed: AtomicU64,
    /// `tool_calls` status persistence failures — NFR-4 requires every
    /// request to end in an explicit status; a spike in this counter = alarm.
    pub persist_errors: AtomicU64,
}

impl Metrics {
    pub fn snapshot(&self, queue_depth: usize) -> Value {
        json!({
            "tools_total": self.tools_total.load(Ordering::Relaxed),
            "tools_succeeded": self.tools_succeeded.load(Ordering::Relaxed),
            "tools_failed": self.tools_failed.load(Ordering::Relaxed),
            "persist_errors": self.persist_errors.load(Ordering::Relaxed),
            "queue_depth": queue_depth,
        })
    }
}

/// Per-tool metrics for observability aggregation (T-4.10).
#[derive(Debug, Default, Clone)]
pub struct ToolStat {
    pub calls: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
}

/// Metrics isolated per workspace (T-3.9, T-4.10).
#[derive(Debug, Default, Clone)]
pub struct WorkspaceMetrics {
    pub tools_total: u64,
    pub tools_succeeded: u64,
    pub tools_failed: u64,
    pub timed_out: u64,
    pub expired: u64,
    pub cancelled: u64,
    pub policy_denied: u64,
    pub quota_exceeded: u64,
    pub circuit_trips: u64,
    pub claim_capability_rejections: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
    pub patch_ops: u64,
    pub total_patch_bytes: u64,
    pub total_target_file_bytes: u64,
    pub by_tool: HashMap<String, ToolStat>,
}

/// Tool execution context (shared with queue workers).
pub struct ToolRuntime {
    pub db: Mutex<mcp_studio_storage::db::Db>,
    pub metrics: Metrics,
    /// Per-workspace metrics so that workspaces A and B stay isolated (T-3.9).
    pub ws_metrics: Mutex<HashMap<String, WorkspaceMetrics>>,
    /// Per-workspace tool allowlist/denylist checked before the queue (T-3.8).
    pub tool_policies: Mutex<HashMap<String, ToolPolicy>>,
    /// Per-workspace command allowlist for `job.start` (default-deny).
    pub job_command_policies: Mutex<HashMap<String, mcp_studio_core::policy::JobCommandPolicy>>,
    /// Per-workspace sliding-window quota tracker (F18: T-18.2).
    pub quotas: Mutex<mcp_studio_core::policy::QuotaTracker>,
    /// Per-session runaway loop circuit breaker & rate quota tracker (F34: T-34.1/T-34.2).
    pub session_guard: Mutex<mcp_studio_core::policy::SessionGuardTracker>,
    /// Project directories allowed for mutation (T-3.8; deny by default).
    pub trusted_dir_projects: Vec<PathBuf>,
    pub max_contract_mutations: u32,
    pub lease_ms: i64,
    pub timeout_ms: i64,
    pub ping_pong_window_ms: i64,
    pub ping_pong_threshold: u32,
    /// Pepper for hashing workspace tokens (F3c). Dev default; in production
    /// derived from the master key.
    pub token_pepper: Vec<u8>,
    /// AEAD master key for the `secrets` table (F3a/F3d/F5/F6).
    pub master_key: mcp_studio_storage::secrets::MasterKey,
    /// Background job manager with heartbeat & completion notices (A9).
    pub jobs: Arc<mcp_studio_core::jobs::BackgroundJobs>,
    /// Supervised Dashboard-registered workspace command runner.
    pub commands: Arc<mcp_studio_core::commands::CommandSupervisor>,
    /// Active `(workspace_id, alias) -> ticket_ids` bindings for recording command verification evidence (`T-32.1`).
    pub active_command_tickets: Mutex<HashMap<(String, String), Vec<String>>>,
    /// Virtual editor runtime (BufferStore + CommitPipeline + AST symbols, D28 / T-9.5).
    pub virtual_editor: Mutex<crate::virtual_editor::VirtualEditorManager>,
    /// Adaptive resource governor enforcing 75%-80% RAM ceilings & cooperative reclaim (F29 / D48).
    pub governor: Arc<mcp_studio_core::resources::ResourceGovernor>,
    /// Optional callback registered by `http::build_state` to reclaim ControlState non-critical caches (`L1`).
    control_reclaim_hook: Mutex<Option<ControlReclaimHook>>,
    /// Optional callback registered by `http::build_state` to publish cross-workspace contract change events (F35).
    contract_event_hook: Mutex<Option<ContractEventHook>>,
    /// Maximum byte budget for symbol query payloads (`T-10.4`).
    pub symbol_info_budget: AtomicUsize,
    /// Maximum character budget for MCP tool text responses (`T-10.4`).
    pub default_max_tool_answer_chars: AtomicUsize,
    /// Outbound SSRF policy for JWKS/OAuth fetches (default blocks loopback/private/metadata).
    ssrf_policy: Mutex<mcp_studio_core::proxy::SsrfPolicy>,
    /// In-memory cache for GitHub App Installation Access Token (`AS-A.2`).
    pub agent_support_cache: Mutex<crate::agent_support::InstallationTokenCache>,
    /// Per-workspace sliding-window rate limiter for `agent_support.create_issue` (`AS-B.2`).
    pub agent_support_limiter: Mutex<crate::agent_support::AgentSupportRateLimiter>,
    #[cfg(test)]
    pub(crate) github_api_test_endpoint:
        Mutex<Option<(String, mcp_studio_core::proxy::SsrfPolicy)>>,
    /// Boot-time durable queue recovery policy & summary (F20: T-20.1).
    replay_policy: Mutex<mcp_studio_core::queue::ReplayPolicy>,
    boot_replay: Mutex<Option<BootReplaySummary>>,
    pub queue: OnceLock<Arc<Queue>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootReplaySummary {
    pub policy: mcp_studio_core::queue::ReplayPolicy,
    pub requeued: usize,
    pub abandoned: usize,
    pub exhausted: usize,
    pub recovered_at: i64,
}

#[cfg(test)]
pub const DEV_PEPPER: &[u8] = b"mcp-studio-dev-pepper";

impl ToolRuntime {
    #[cfg(test)]
    pub fn new(db: mcp_studio_storage::db::Db, timeout_ms: i64) -> Arc<ToolRuntime> {
        Self::new_with_pepper(db, timeout_ms, DEV_PEPPER.to_vec())
    }

    #[cfg(test)]
    pub fn new_with_pepper(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
    ) -> Arc<ToolRuntime> {
        Self::new_with_options(
            db,
            timeout_ms,
            token_pepper,
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            Vec::new(),
        )
    }

    pub fn new_with_options(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
        master_key: mcp_studio_storage::secrets::MasterKey,
        trusted_dir_projects: Vec<PathBuf>,
    ) -> Arc<ToolRuntime> {
        Self::new_with_governor(
            db,
            timeout_ms,
            token_pepper,
            master_key,
            trusted_dir_projects,
            Arc::new(mcp_studio_core::resources::ResourceGovernor::default()),
        )
    }

    pub fn new_with_governor(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
        master_key: mcp_studio_storage::secrets::MasterKey,
        trusted_dir_projects: Vec<PathBuf>,
        governor: Arc<mcp_studio_core::resources::ResourceGovernor>,
    ) -> Arc<ToolRuntime> {
        let rt = Arc::new(ToolRuntime {
            db: Mutex::new(db),
            metrics: Metrics::default(),
            ws_metrics: Mutex::new(HashMap::new()),
            tool_policies: Mutex::new(HashMap::new()),
            job_command_policies: Mutex::new(HashMap::new()),
            quotas: Mutex::new(mcp_studio_core::policy::QuotaTracker::default()),
            session_guard: Mutex::new(mcp_studio_core::policy::SessionGuardTracker::default()),
            trusted_dir_projects,
            max_contract_mutations: 2,
            lease_ms: 30 * 60 * 1000,
            timeout_ms,
            ping_pong_window_ms: 180_000,
            ping_pong_threshold: 3,
            token_pepper,
            master_key,
            jobs: mcp_studio_core::jobs::BackgroundJobs::new(),
            commands: mcp_studio_core::commands::CommandSupervisor::new(),
            active_command_tickets: Mutex::new(HashMap::new()),
            virtual_editor: Mutex::new(crate::virtual_editor::VirtualEditorManager::new(
                std::env::temp_dir().join(format!("mcp-studio-buffers-{}", std::process::id())),
            )),
            governor,
            control_reclaim_hook: Mutex::new(None),
            contract_event_hook: Mutex::new(None),
            symbol_info_budget: AtomicUsize::new(32_768),
            default_max_tool_answer_chars: AtomicUsize::new(32_768),
            ssrf_policy: Mutex::new(mcp_studio_core::proxy::SsrfPolicy::default()),
            agent_support_cache: Mutex::new(crate::agent_support::InstallationTokenCache::default()),
            agent_support_limiter: Mutex::new(
                crate::agent_support::AgentSupportRateLimiter::default(),
            ),
            #[cfg(test)]
            github_api_test_endpoint: Mutex::new(None),
            replay_policy: Mutex::new(mcp_studio_core::queue::ReplayPolicy::None),
            boot_replay: Mutex::new(None),
            queue: OnceLock::new(),
        });
        let weak_rt = Arc::downgrade(&rt);
        rt.commands.set_status_hook(Arc::new(move |snap| {
            if let Some(runtime) = weak_rt.upgrade() {
                runtime.on_command_snapshot_updated(snap);
            }
        }));
        rt
    }

    /// Register a weak-referenced ControlState reclaim callback (`HttpTraceStore`, `ReadCache`,
    /// `Logger` rings, `live_workspaces_cache`) invoked by [`Self::reclaim_for_pressure`] (`D48`).
    pub fn set_control_reclaim_hook(&self, hook: ControlReclaimHook) {
        let mut slot = mcp_studio_core::lock(&self.control_reclaim_hook);
        *slot = Some(hook);
    }

    pub fn set_contract_event_hook(&self, hook: ContractEventHook) {
        let mut slot = mcp_studio_core::lock(&self.contract_event_hook);
        *slot = Some(hook);
    }

    pub fn emit_contract_change_event(&self, consumer_workspace_id: &str, payload: Value) {
        let hook = mcp_studio_core::lock(&self.contract_event_hook).clone();
        if let Some(cb) = hook {
            cb(consumer_workspace_id, payload);
        }
    }

    /// Single-flight cooperative reclaim coordinator (`D48` / `T-29.4`) executed in strict cost order
    /// without ever nesting `self.db` and `self.virtual_editor` locks:
    /// 1. L1 non-critical caches (`jwks_cache`, `HttpTraceStore`, `ReadCache`, `Logger` rings, `live_workspaces_cache`)
    /// 2. L2 cold non-pinned virtual buffers + orphan `committed_log` pruning (`VirtualEditorManager::reclaim`)
    /// 3. Idle or excess warm LSP sidecar sessions (`reap_lsp_sessions`, keeping delegated `lsp` mode intact)
    /// 4. SQLite `Db::shrink_memory` (preserving >= 2 MiB floor, gated by 15s heavy-reclaim cooldown)
    pub fn reclaim_for_pressure(&self, requested_bytes: u64, now: i64) -> u64 {
        use mcp_studio_core::resources::PressureLevel;

        let snap = self.governor.snapshot();
        // When invoked on-demand for a failed claim during Normal pressure, escalate reclaim scope
        // to at least Tight for caches and Contention for cold buffers so memory is genuinely freed.
        let cache_level = if requested_bytes > 0 {
            snap.pressure_level.max(PressureLevel::Tight)
        } else {
            snap.pressure_level
        };
        let allow_heavy = self.governor.try_acquire_heavy_reclaim_slot(now);
        let mut freed_bytes = 0u64;

        // Stage 1: L1 non-critical in-memory caches.
        let jwks_evicted = crate::auth::reclaim_jwks_cache(cache_level, now, allow_heavy);
        freed_bytes = freed_bytes.saturating_add((jwks_evicted as u64).saturating_mul(2_048));

        let hook = mcp_studio_core::lock(&self.control_reclaim_hook).clone();
        if let Some(cb) = hook {
            freed_bytes = freed_bytes.saturating_add(cb(cache_level, now, allow_heavy));
        }

        // Stage 2: L2 cold non-pinned virtual buffers + orphan committed_log pruning.
        let ve_level = if requested_bytes > 0 {
            snap.pressure_level.max(PressureLevel::Contention)
        } else {
            snap.pressure_level
        };
        let ve_target = snap.effective_budget_bytes.saturating_sub(requested_bytes);
        let ve_stats = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.reclaim(ve_level, ve_target, now, allow_heavy)
        };
        freed_bytes = freed_bytes.saturating_add(ve_stats.freed_bytes);

        // Stage 2b: Reap idle or excess warm LSP sidecar sessions per pressure tier (D48 / K-LSP-05).
        // Runs outside `self.db` and `self.virtual_editor` locks; graceful shutdown runs outside
        // the LSP pool mutex. Delegated explicit `lsp` requests simply respawn on demand.
        const ESTIMATED_LSP_SESSION_RSS_BYTES: u64 = 16 * 1024 * 1024;
        let (lsp_ttl_secs, lsp_max_sessions) = ve_level.lsp_pool_limits();
        let lsp_reaped = mcp_studio_ast_engine::reap_lsp_sessions(
            std::time::Duration::from_secs(lsp_ttl_secs),
            lsp_max_sessions,
        ) as u64;
        freed_bytes =
            freed_bytes.saturating_add(lsp_reaped.saturating_mul(ESTIMATED_LSP_SESSION_RSS_BYTES));

        // Stage 3: SQLite page cache shrink (cooldown-gated, preserves >= 2 MiB working floor).
        if allow_heavy && (ve_level >= PressureLevel::Contention || requested_bytes > 0) {
            let target_kb = ve_level.sqlite_target_cache_kb();
            let conn = mcp_studio_core::lock(&self.db);
            if let Ok(applied_kb) = conn.shrink_memory(target_kb) {
                let reduced_kb = mcp_studio_storage::db::DEFAULT_SQLITE_CACHE_KB
                    .saturating_sub(applied_kb)
                    .max(0) as u64;
                freed_bytes = freed_bytes.saturating_add(reduced_kb.saturating_mul(1024));
            }
        }

        freed_bytes
    }

    /// Reserve `bytes` against [`ResourceGovernor`] via `try_claim -> reclaim_for_pressure -> bounded retry (<= 3x)`.
    pub async fn claim_memory(
        &self,
        bytes: u64,
        priority: mcp_studio_core::resources::ClaimPriority,
    ) -> Result<mcp_studio_core::resources::MemoryClaimGuard, ToolFailure> {
        self.governor
            .claim_with_reclaim(bytes, priority, |needed| {
                self.reclaim_for_pressure(needed, now_ms())
            })
            .await
            .map_err(|e| {
                ToolFailure::new(e.code(), e.to_string()).with_retry_after_ms(e.retry_after_ms())
            })
    }

    /// Estimate file size on disk before opening/reading so `MemoryClaimGuard` can reserve upfront.
    fn estimate_workspace_file_bytes(&self, workspace_id: &str, args: &Value) -> u64 {
        const MIN_FILE_CLAIM_BYTES: u64 = 4_096;
        let Some(rel_path) = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return MIN_FILE_CLAIM_BYTES;
        };
        let proj_dir = {
            let conn = mcp_studio_core::lock(&self.db);
            match mcp_studio_storage::workspaces::get(conn.conn(), workspace_id) {
                Ok(opt) => opt
                    .map(|w| w.project_dir)
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from),
                Err(e) => {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "failed to load workspace project_dir for memory claim estimate",
                            "workspace_id": workspace_id,
                            "error": e.to_string(),
                        })
                    );
                    None
                }
            }
        };
        let Some(dir) = proj_dir else {
            return MIN_FILE_CLAIM_BYTES;
        };
        let Some(safe_rel) = mcp_studio_core::editor::buffer::safe_relative(rel_path) else {
            return MIN_FILE_CLAIM_BYTES;
        };
        std::fs::metadata(dir.join(safe_rel))
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len().max(MIN_FILE_CLAIM_BYTES))
            .unwrap_or(MIN_FILE_CLAIM_BYTES)
    }

    /// Configure the persistent SSD journal directory for virtual buffers (called once at boot).
    pub fn set_journal_root(&self, root: PathBuf) {
        let mut ve = mcp_studio_core::lock(&self.virtual_editor);
        let line_ending = ve.line_ending();
        let mut mgr = crate::virtual_editor::VirtualEditorManager::new(root);
        mgr.set_line_ending(line_ending);
        *ve = mgr;
    }

    /// Configure line-ending normalization (`native` / `lf` / `crlf`) for disk commits (`T-10.4`).
    pub fn set_line_ending(&self, mode: mcp_studio_core::editor::commit::LineEnding) {
        let mut ve = mcp_studio_core::lock(&self.virtual_editor);
        ve.set_line_ending(mode);
    }

    /// Configure upstream output budgets (`symbol_info_budget`, `default_max_tool_answer_chars`, `T-10.4`).
    pub fn set_output_budgets(&self, symbol_budget: usize, answer_chars: usize) {
        self.symbol_info_budget
            .store(symbol_budget.max(256), Ordering::Relaxed);
        self.default_max_tool_answer_chars
            .store(answer_chars.max(512), Ordering::Relaxed);
    }

    pub fn symbol_info_budget(&self) -> usize {
        self.symbol_info_budget.load(Ordering::Relaxed)
    }

    pub fn max_tool_answer_chars(&self) -> usize {
        self.default_max_tool_answer_chars.load(Ordering::Relaxed)
    }

    /// Periodic background janitor tick (D28 / D29 / D40 / T-9.4 & T-9.9):
    /// 1. Evicts idle MCP sessions (20m header / 1h body UUID), reopens active tickets
    ///    and releases creator ownership on expired sessions, discarding virtual buffers & locks.
    /// 2. Runs `repo::janitor_run_with_events` to escalate due emergency requests (1 min),
    ///    release expired leases, move expired virtual sessions to `pending`, and purge expired tickets.
    /// 3. Freezes any virtual buffer whose ticket is now in `pending` state.
    /// 4. Reaps idle/excess warm LSP sidecar sessions per `ResourceGovernor` pressure tier (`D48` / `K-LSP-05`).
    pub fn run_janitor_tick_full(&self, now: i64) -> Result<JanitorFullTick, String> {
        let mut active_runtime_sessions: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        for (ws_id, agent_id) in self.jobs.running_workspace_agents() {
            if let Some(sid) = agent_id.strip_prefix("session:") {
                active_runtime_sessions.insert((ws_id, sid.to_string()));
            }
        }
        for (ws_id, trigger) in self.commands.running_workspace_triggers() {
            if let Some(sid) = trigger
                .strip_prefix("mcp:session:")
                .or_else(|| trigger.strip_prefix("session:"))
            {
                active_runtime_sessions.insert((ws_id, sid.to_string()));
            }
        }

        let (stats, escalated, due_disputes, reopened_pairs, pending_pairs) = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::mcp_sessions::refresh_due_active_single_sessions(
                conn.conn(),
                now,
                &active_runtime_sessions,
            )
            .map_err(|e| e.to_string())?;
            let (_expired_sessions, reopened) =
                mcp_studio_storage::mcp_sessions::expire_idle_sessions(conn.conn(), now)
                    .map_err(|e| e.to_string())?;
            let (released, deleted, escalated) =
                repo::janitor_run_with_events(conn.conn(), now).map_err(|e| e.to_string())?;
            let due_disputes =
                mcp_studio_storage::disputes::evaluate_due_disputes(conn.conn(), None, now)
                    .map_err(|e| e.to_string())?;
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Ok(mut stmt) = conn
                .conn()
                .prepare("SELECT workspace_id, id FROM tickets WHERE state = 'pending'")
                && let Ok(rows) =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            {
                for row in rows.flatten() {
                    pairs.push(row);
                }
            }
            (
                (released + reopened.len() as u32, deleted),
                escalated,
                due_disputes,
                reopened,
                pairs,
            )
        };
        let janitor_pressure_level;
        {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            for (ws_id, tid) in reopened_pairs {
                // Best-effort buffer discard when idle session expires and ticket reopens.
                if let Err(e) = ve.discard_buffer(&ws_id, &tid) {
                    eprintln!(
                        "{}",
                        json!({ "level": "warn", "msg": "failed to discard virtual buffer during janitor tick", "workspace_id": ws_id, "ticket_id": tid, "error": e })
                    );
                }
            }
            for (ws_id, tid) in pending_pairs {
                ve.freeze_ticket(&ws_id, &tid);
            }
            // Cooperative idle + budget reclaim driven by ResourceGovernor on every janitor tick (D48 / T-29.3).
            let gov_snap = self.governor.snapshot();
            janitor_pressure_level = gov_snap.pressure_level;
            let allow_shrink = gov_snap.pressure_level
                >= mcp_studio_core::resources::PressureLevel::Contention
                && self.governor.try_acquire_heavy_reclaim_slot(now);
            let reclaim_stats = ve.reclaim(
                gov_snap.pressure_level,
                gov_snap.effective_budget_bytes,
                now,
                allow_shrink,
            );
            if reclaim_stats.idle_evicted > 0
                || reclaim_stats.budget_evicted > 0
                || reclaim_stats.committed_logs_pruned > 0
            {
                self.governor.budget().record_reclaim_event();
            }
        }
        // Outside `self.db` and `self.virtual_editor` locks: reap idle/excess warm LSP sidecars.
        let (lsp_ttl_secs, lsp_max_sessions) = janitor_pressure_level.lsp_pool_limits();
        let lsp_reaped = mcp_studio_ast_engine::reap_lsp_sessions(
            std::time::Duration::from_secs(lsp_ttl_secs),
            lsp_max_sessions,
        );
        if lsp_reaped > 0 {
            self.governor.budget().record_reclaim_event();
        }
        Ok((stats.0, stats.1, escalated, due_disputes))
    }

    pub fn run_janitor_tick_with_events(&self, now: i64) -> Result<JanitorTickEvents, String> {
        let (released, deleted, escalated, _) = self.run_janitor_tick_full(now)?;
        Ok((released, deleted, escalated))
    }

    pub fn run_janitor_tick(&self, now: i64) -> Result<(u32, u32), String> {
        let (released, deleted, _) = self.run_janitor_tick_with_events(now)?;
        Ok((released, deleted))
    }

    pub fn ssrf_policy(&self) -> mcp_studio_core::proxy::SsrfPolicy {
        *mcp_studio_core::lock(&self.ssrf_policy)
    }

    #[cfg(test)]
    pub fn set_allow_private_dev(&self, allow: bool) {
        mcp_studio_core::lock(&self.ssrf_policy).allow_private_dev = allow;
    }

    #[cfg(test)]
    pub fn set_tool_policy(&self, workspace_id: &str, policy: ToolPolicy) {
        let mut guard = mcp_studio_core::lock(&self.tool_policies);
        guard.insert(workspace_id.to_string(), policy);
    }

    pub fn is_tool_allowed(&self, workspace_id: &str, tool: &str) -> bool {
        let guard = mcp_studio_core::lock(&self.tool_policies);
        guard.get(workspace_id).is_none_or(|p| p.is_allowed(tool))
    }

    /// Evaluate the workspace Policy DSL ruleset deterministically before admission to the queue (F17: T-17.2).
    pub fn evaluate_policy_dsl(
        &self,
        workspace_id: &str,
        ctx: &mcp_studio_core::policy::PolicyContext<'_>,
    ) -> Result<mcp_studio_core::policy::PolicyDecision, ToolFailure> {
        let raw = {
            let db = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::workspaces::get_policy_dsl(db.conn(), workspace_id).map_err(
                |e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new(
                        "db_error",
                        format!("failed to load workspace policy DSL: {e}"),
                    )
                },
            )?
        };
        Ok(match mcp_studio_core::policy::parse_policy_dsl(&raw) {
            Ok(ruleset) => ruleset.evaluate(ctx),
            Err(e) => mcp_studio_core::policy::PolicyDecision {
                allowed: false,
                effect: mcp_studio_core::policy::PolicyEffect::Deny,
                matched_rule_id: None,
                reason: format!("stored workspace policy DSL is invalid (fail-closed): {e}"),
            },
        })
    }

    /// Enforce per-workspace resource and rate-budget quotas before queue admission (F18: T-18.2).
    pub fn check_workspace_quota(
        &self,
        workspace_id: &str,
        now_ms: i64,
    ) -> Result<(), QuotaCheckError> {
        let bucket = mcp_studio_core::policy::utc_bucket_day(now_ms);
        let (cfg, daily_tokens, index_symbols) = {
            let db = mcp_studio_core::lock(&self.db);
            let cfg = mcp_studio_storage::workspaces::get_quotas(db.conn(), workspace_id).map_err(
                |e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    QuotaCheckError::Db(ToolFailure::new(
                        "db_error",
                        format!("failed to load workspace quotas: {e}"),
                    ))
                },
            )?;
            let daily = if cfg.max_daily_tokens > 0 {
                mcp_studio_storage::workspaces::daily_tokens_used(db.conn(), workspace_id, &bucket)
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        QuotaCheckError::Db(ToolFailure::new(
                            "db_error",
                            format!("failed to query workspace daily token usage: {e}"),
                        ))
                    })?
            } else {
                0
            };
            let syms = if cfg.max_index_symbols > 0 {
                mcp_studio_storage::workspaces::workspace_symbol_count(db.conn(), workspace_id)
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        QuotaCheckError::Db(ToolFailure::new(
                            "db_error",
                            format!("failed to query workspace symbol count: {e}"),
                        ))
                    })?
            } else {
                0
            };
            (cfg, daily, syms)
        };
        let buffer_bytes = if cfg.max_buffer_bytes > 0 {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.workspace_buffer_bytes(workspace_id)
        } else {
            0
        };
        let snapshot = mcp_studio_core::policy::QuotaUsageSnapshot {
            daily_tokens,
            buffer_bytes,
            index_symbols,
        };
        let res = {
            let mut tracker = mcp_studio_core::lock(&self.quotas);
            tracker.check_and_record_call(workspace_id, &cfg, snapshot, now_ms)
        };
        if res.is_err() {
            let mut m = mcp_studio_core::lock(&self.ws_metrics);
            m.entry(workspace_id.to_string())
                .or_default()
                .quota_exceeded += 1;
        }
        res.map_err(QuotaCheckError::Exceeded)
    }

    /// Record completed tool execution duration and estimated token/cost analytics (F18: T-18.2, T-18.3).
    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_usage_analytics(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_key: &str,
        input_bytes: usize,
        output_bytes: usize,
        delta_saved_bytes: u64,
        duration_ms: u64,
        now_ms: i64,
    ) {
        {
            let mut tracker = mcp_studio_core::lock(&self.quotas);
            tracker.record_execution_ms(workspace_id, duration_ms, now_ms);
        }
        let input_tokens = mcp_studio_core::policy::estimate_tokens(input_bytes);
        let output_tokens = mcp_studio_core::policy::estimate_tokens(output_bytes);
        let delta_saved_tokens = delta_saved_bytes / 4;
        let bucket = mcp_studio_core::policy::utc_bucket_day(now_ms);

        let db = mcp_studio_core::lock(&self.db);
        let cfg = match mcp_studio_storage::workspaces::get_quotas(db.conn(), workspace_id) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "warn: failed to load workspace quotas for analytics (workspace_id={workspace_id}): {e}"
                );
                Default::default()
            }
        };
        let cost_micros =
            mcp_studio_core::policy::estimate_cost_micros(input_tokens, output_tokens, &cfg);
        if mcp_studio_storage::workspaces::record_token_usage(
            db.conn(),
            workspace_id,
            agent_id,
            session_key,
            &bucket,
            input_tokens,
            output_tokens,
            delta_saved_tokens,
            cost_micros,
            now_ms,
        )
        .is_err()
        {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Load a workspace row strictly, counting `persist_errors` and returning `db_error`
    /// on SQLite failure, or `not_found` when the workspace row does not exist (`T-SH.1`).
    pub(super) fn load_workspace_required(
        &self,
        conn: &rusqlite::Connection,
        workspace_id: &str,
        context: &str,
    ) -> Result<mcp_studio_storage::workspaces::Workspace, ToolFailure> {
        mcp_studio_storage::workspaces::get(conn, workspace_id)
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new(
                    "db_error",
                    format!("failed to load workspace {context}: {e}"),
                )
            })?
            .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))
    }

    /// Parse workspace `ignored_paths_json`, counting `persist_errors` and failing closed
    /// with `db_error` when the stored JSON is corrupt.
    pub(crate) fn parse_workspace_ignored_paths(
        &self,
        raw: &str,
    ) -> Result<Vec<String>, ToolFailure> {
        mcp_studio_core::policy::parse_ignored_paths_json(raw).map_err(|e| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            ToolFailure::new(
                "db_error",
                format!("corrupt workspace ignored_paths_json: {e}"),
            )
        })
    }

    /// Read the active Git branch name from `<project_dir>/.git/HEAD` if available.
    pub fn workspace_git_branch(&self, workspace_id: &str) -> Result<Option<String>, ToolFailure> {
        let Some(project_dir) = ({
            let db = mcp_studio_core::lock(&self.db);
            workspace_project_dir(db.conn(), workspace_id).inspect_err(|_| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            })?
        }) else {
            return Ok(None);
        };
        let head = match std::fs::read_to_string(project_dir.join(".git/HEAD")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to read .git/HEAD for workspace branch lookup",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
                return Ok(None);
            }
        };
        let trimmed = head.trim();
        if let Some(ref_path) = trimmed.strip_prefix("ref:") {
            let r = ref_path.trim();
            return Ok(Some(r.strip_prefix("refs/heads/").unwrap_or(r).to_string()));
        }
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.chars().take(12).collect()));
        }
        Ok(None)
    }

    #[cfg(test)]
    pub fn set_job_command_policy(
        &self,
        workspace_id: &str,
        policy: mcp_studio_core::policy::JobCommandPolicy,
    ) {
        let mut guard = mcp_studio_core::lock(&self.job_command_policies);
        guard.insert(workspace_id.to_string(), policy);
    }

    /// Check whether `program` is allowed for `job.start` in `workspace_id`.
    /// Always blocks forbidden shells and disk-mutating binaries (D28 / T-9.6).
    /// When a workspace `JobCommandPolicy` is configured, it must explicitly allow `program`.
    pub fn is_job_command_allowed(&self, workspace_id: &str, program: &str) -> bool {
        if mcp_studio_core::policy::is_forbidden_job_program(program) {
            return false;
        }
        let guard = mcp_studio_core::lock(&self.job_command_policies);
        match guard.get(workspace_id) {
            Some(p) => p.is_allowed(program),
            None => true,
        }
    }

    pub fn metrics_for(&self, workspace_id: &str) -> WorkspaceMetrics {
        let guard = mcp_studio_core::lock(&self.ws_metrics);
        guard.get(workspace_id).cloned().unwrap_or_default()
    }

    fn record_ws_metric(&self, workspace_id: &str, f: impl FnOnce(&mut WorkspaceMetrics)) {
        let mut guard = mcp_studio_core::lock(&self.ws_metrics);
        f(guard.entry(workspace_id.to_string()).or_default());
    }

    pub fn start_queue(self: &Arc<Self>) {
        let rt = self.clone();
        let executor: mcp_studio_core::queue::Executor = Arc::new(move |job: Job| {
            let rt = rt.clone();
            Box::pin(async move { rt.execute_sync(job).await })
        });
        if self.queue.get().is_some() {
            return;
        }
        let q = Queue::start_with_governor(
            QueueConfig::default(),
            executor,
            Some(Arc::clone(&self.governor)),
        );
        if self.queue.set(q).is_err() {
            eprintln!(
                "{}",
                json!({
                    "level": "warn",
                    "msg": "tool runtime queue was already initialized concurrently",
                })
            );
        }
    }
}

impl ToolRuntime {
    /// Queue depth for telemetry.
    pub fn queue_depth(&self) -> usize {
        self.queue.get().map(|q| q.depth()).unwrap_or(0)
    }

    /// Current effective worker concurrency limit after governor CPU/RAM degradation (`D48`).
    pub fn effective_worker_limit(&self) -> usize {
        self.queue
            .get()
            .map(|q| q.effective_worker_limit())
            .unwrap_or_else(|| {
                self.governor
                    .effective_worker_limit(QueueConfig::default().workers)
            })
    }

    /// Active durable queue replay policy (`none` | `idempotent_only`, F20: T-20.1).
    pub fn replay_policy(&self) -> mcp_studio_core::queue::ReplayPolicy {
        *mcp_studio_core::lock(&self.replay_policy)
    }

    /// Boot-time durable queue recovery summary, if recovery has run.
    pub fn boot_replay_summary(&self) -> Option<BootReplaySummary> {
        mcp_studio_core::lock(&self.boot_replay).clone()
    }

    /// Recover unfinished durable queue checkpoints at startup according to `policy` (F20: T-20.1).
    /// Must be called after `start_queue()`.
    pub fn recover_durable_queue_on_boot(
        self: &Arc<Self>,
        policy: mcp_studio_core::queue::ReplayPolicy,
    ) -> Result<BootReplaySummary, String> {
        *mcp_studio_core::lock(&self.replay_policy) = policy;
        let now = now_ms();
        let report = {
            let conn = mcp_studio_core::lock(&self.db);
            let rep = mcp_studio_storage::queue::recover_on_boot(conn.conn(), policy, now)
                .map_err(|e| e.to_string())?;
            if (rep.abandoned_count > 0 || rep.exhausted_count > 0 || !rep.requeued_jobs.is_empty())
                && mcp_studio_storage::accounts::insert_audit(
                    conn.conn(),
                    "system",
                    None,
                    "queue.boot_replay",
                    Some("system"),
                    None,
                    None,
                    &format!(
                        r#"{{"policy":"{}","requeued":{},"abandoned":{},"exhausted":{}}}"#,
                        policy.as_str(),
                        rep.requeued_jobs.len(),
                        rep.abandoned_count,
                        rep.exhausted_count
                    ),
                    now,
                )
                .is_err()
            {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
            rep
        };

        let mut submitted = 0usize;
        if let Some(queue) = self.queue.get() {
            for dq in &report.requeued_jobs {
                let parsed_args: Value =
                    serde_json::from_str(&dq.payload_json).unwrap_or_else(|_| json!({}));
                let job = Job {
                    call_id: dq.id.clone(),
                    workspace_id: dq.workspace_id.clone(),
                    tool: dq.tool_name.clone(),
                    agent_id: dq.agent_id.clone(),
                    session_id: dq.session_id.clone(),
                    ticket_id: dq.ticket_id.clone(),
                    args: parsed_args,
                    deadline_at: now + self.timeout_ms,
                };
                match queue.submit(job) {
                    Ok(rx) => {
                        submitted += 1;
                        tokio::spawn(async move {
                            // Background replay execution; final state is persisted in execute_sync.
                            drop(rx.await);
                        });
                    }
                    Err(_) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        if mcp_studio_storage::queue::mark_failed(
                            conn.conn(),
                            &dq.id,
                            "boot_replay_queue_full",
                            now_ms(),
                        )
                        .is_err()
                        {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        let summary = BootReplaySummary {
            policy,
            requeued: submitted,
            abandoned: report.abandoned_count,
            exhausted: report.exhausted_count,
            recovered_at: now,
        };
        *mcp_studio_core::lock(&self.boot_replay) = Some(summary.clone());
        Ok(summary)
    }

    /// Execute the job on a worker: persist status (queued→running→final) in
    /// `tool_calls` and `durable_queue_jobs`, run the handler, return the result.
    async fn execute_sync(self: &Arc<Self>, job: Job) -> Result<Value, ToolFailure> {
        let now = now_ms();
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::mark_tool_call(conn.conn(), &job.call_id, "running", None, now)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            if mcp_studio_storage::queue::mark_running(conn.conn(), &job.call_id, now).is_err() {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        // Acquire RAII MemoryClaimGuard before heavy allocation paths (`F29` / `D48` / `T-29.4`).
        // Release-priority tools (`buffer.commit`, `buffer.discard`, `ticket.release`, etc.) use
        // `ClaimPriority::ReleaseOnly` so they are never blocked even under `L3 Critical`.
        const ESTIMATED_JOB_RING_BYTES: u64 =
            (mcp_studio_core::jobs::MAX_OUTPUT_TAIL_BYTES as u64) * 2 + 8_192;
        let mem_claim: Result<Option<mcp_studio_core::resources::MemoryClaimGuard>, ToolFailure> =
            if mcp_studio_core::queue::is_release_priority_tool(&job.tool) {
                self.claim_memory(0, mcp_studio_core::resources::ClaimPriority::ReleaseOnly)
                    .await
                    .map(Some)
            } else if matches!(job.tool.as_str(), "buffer.open" | "file.read") {
                let est = self.estimate_workspace_file_bytes(&job.workspace_id, &job.args);
                self.claim_memory(est, mcp_studio_core::resources::ClaimPriority::Interactive)
                    .await
                    .map(Some)
            } else if job.tool == "job.start" {
                self.claim_memory(
                    ESTIMATED_JOB_RING_BYTES,
                    mcp_studio_core::resources::ClaimPriority::Background,
                )
                .await
                .map(Some)
            } else {
                Ok(None)
            };

        let result = match mem_claim {
            Err(e) => Err(e),
            Ok(_mem_guard) => {
                if job.tool == "job.wait" {
                    self.handle_job_wait(
                        &job.workspace_id,
                        &job.agent_id,
                        job.session_id.as_deref(),
                        &job.args,
                    )
                    .await
                } else if job.tool == "ticket.check" {
                    self.handle_ticket_check_async(
                        &job.workspace_id,
                        &job.agent_id,
                        job.session_id.as_deref(),
                        &job.args,
                    )
                    .await
                } else if job.tool == "agent_support.create_issue" {
                    self.handle_agent_support_create_issue_async(
                        &job.workspace_id,
                        &job.agent_id,
                        &job.args,
                    )
                    .await
                } else if job.tool == "cmd.exec" {
                    self.handle_cmd_exec(
                        &job.workspace_id,
                        &job.agent_id,
                        job.session_id.as_deref(),
                        &job.args,
                    )
                    .await
                } else if job.tool == "cmd.kill" {
                    self.handle_cmd_kill(&job.workspace_id, &job.args).await
                } else if job.tool == "session.run_probe" {
                    self.handle_session_run_probe(
                        &job.workspace_id,
                        &job.agent_id,
                        job.session_id.as_deref(),
                        &job.args,
                    )
                    .await
                } else if job.tool.starts_with("git.") || job.tool.starts_with("gh.") {
                    let rt = self.clone();
                    let ws_id = job.workspace_id.clone();
                    let tool = job.tool.clone();
                    let agent_id = job.agent_id.clone();
                    let sid = job.session_id.clone();
                    let args = job.args.clone();
                    let call_id = job.call_id.clone();
                    match tokio::task::spawn_blocking(move || {
                        rt.dispatch_args(&ws_id, &tool, &agent_id, sid.as_deref(), &args, &call_id)
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => Err(ToolFailure::new(
                            "internal_error",
                            format!("blocking git/gh worker failed: {e}"),
                        )),
                    }
                } else {
                    self.dispatch_args(
                        &job.workspace_id,
                        &job.tool,
                        &job.agent_id,
                        job.session_id.as_deref(),
                        &job.args,
                        &job.call_id,
                    )
                }
            }
        };

        let now2 = now_ms();
        let latency_ms = now2.saturating_sub(now).max(0) as u64;
        match &result {
            Ok(_) => {
                self.metrics.tools_succeeded.fetch_add(1, Ordering::Relaxed);
                self.record_ws_metric(&job.workspace_id, |m| {
                    m.tools_succeeded += 1;
                    m.total_latency_ms = m.total_latency_ms.saturating_add(latency_ms);
                    m.max_latency_ms = m.max_latency_ms.max(latency_ms);
                    let entry = m.by_tool.entry(job.tool.clone()).or_default();
                    entry.calls += 1;
                    entry.succeeded += 1;
                    entry.total_latency_ms = entry.total_latency_ms.saturating_add(latency_ms);
                    entry.max_latency_ms = entry.max_latency_ms.max(latency_ms);
                });
                let conn = mcp_studio_core::lock(&self.db);
                // The tool result has already been executed — a failure to persist
                // the history must not change the agent's answer, but MUST be visible:
                // counted as persist_errors (NFR-4 alarm), not swallowed.
                if repo::mark_tool_call(conn.conn(), &job.call_id, "succeeded", None, now2).is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
                if mcp_studio_storage::queue::mark_completed(conn.conn(), &job.call_id, now2)
                    .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(f) => {
                self.metrics.tools_failed.fetch_add(1, Ordering::Relaxed);
                self.record_ws_metric(&job.workspace_id, |m| {
                    m.tools_failed += 1;
                    match f.code.as_str() {
                        "timed_out" => m.timed_out += 1,
                        "expired" => m.expired += 1,
                        "cancelled" => m.cancelled += 1,
                        _ => {}
                    }
                    m.total_latency_ms = m.total_latency_ms.saturating_add(latency_ms);
                    m.max_latency_ms = m.max_latency_ms.max(latency_ms);
                    let entry = m.by_tool.entry(job.tool.clone()).or_default();
                    entry.calls += 1;
                    entry.failed += 1;
                    entry.total_latency_ms = entry.total_latency_ms.saturating_add(latency_ms);
                    entry.max_latency_ms = entry.max_latency_ms.max(latency_ms);
                });
                let state: &str = if f.code == "timed_out" || f.code == "expired" {
                    &f.code
                } else {
                    "failed"
                };
                let conn = mcp_studio_core::lock(&self.db);
                if repo::mark_tool_call(conn.conn(), &job.call_id, state, Some(&f.code), now2)
                    .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
                if mcp_studio_storage::queue::mark_failed(conn.conn(), &job.call_id, &f.code, now2)
                    .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        result
    }

    /// Tools/call entry point from MCP on the default workspace.
    #[cfg(test)]
    pub async fn call(&self, agent_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        self.call_in_workspace(DEFAULT_WORKSPACE, agent_id, args)
            .await
    }

    /// Tools/call entry point isolated per workspace (T-1.4, T-3.8, T-3.9).
    #[cfg(test)]
    pub async fn call_in_workspace(
        &self,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        self.call_in_workspace_with_session(workspace_id, agent_id, None, args)
            .await
    }

    /// Tools/call entry point isolated per workspace and effective agent session (D29 / T-9.9).
    pub async fn call_in_workspace_with_session(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        self.metrics.tools_total.fetch_add(1, Ordering::Relaxed);
        self.record_ws_metric(workspace_id, |m| m.tools_total += 1);

        let tool = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "the name field is required"))?
            .to_string();

        // Tool allowlist/denylist is checked BEFORE entering the queue (T-3.8).
        if !self.is_tool_allowed(workspace_id, &tool) {
            self.metrics.tools_failed.fetch_add(1, Ordering::Relaxed);
            self.record_ws_metric(workspace_id, |m| {
                m.tools_failed += 1;
                m.policy_denied += 1;
            });
            return Err(ToolFailure::new(
                "tool_denied",
                format!("tool '{tool}' is not allowed by the workspace policy"),
            ));
        }

        let tool_args = args.get("arguments").cloned().unwrap_or(json!({}));
        let idempotency_key = tool_args
            .get("idempotency_key")
            .and_then(|v| v.as_str())
            .map(String::from);
        let ticket_id = tool_args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        let now = now_ms();
        let args_hash = mcp_studio_core::policy::fingerprint_tool_args(&tool_args);

        // Phase 34 (T-34.2): per-session circuit breaker & quota gate BEFORE DB/worker Queue.
        if let Some(sid) = session_id
            && let Err(v) =
                self.check_session_guard_admission(workspace_id, sid, &tool, args_hash, now)
        {
            return Err(v);
        }

        let call_id = format!("c_{}", short_id());

        // Idempotency (T-1.4): isolated per workspace_id.
        if let Some(key) = &idempotency_key {
            let existing = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::find_by_idempotency(conn.conn(), workspace_id, key)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
            };
            if let Some(prev) = existing {
                return Ok(json!({
                    "replay": true,
                    "call_id": prev.id,
                    "state": prev.state,
                    "tool": prev.tool_name,
                }));
            }
        }

        // Persist + admission.
        let call_row = repo::ToolCall {
            id: call_id.clone(),
            workspace_id: workspace_id.into(),
            ticket_id: ticket_id.clone(),
            agent_id: Some(agent_id.to_string()),
            tool_name: tool.clone(),
            state: "queued".into(),
            idempotency_key,
            deadline_at: Some(now + self.timeout_ms),
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
        };
        let payload_json = serde_json::to_string(&tool_args).unwrap_or_else(|_| "{}".into());
        let is_idempotent = mcp_studio_core::queue::is_tool_idempotent(&tool);
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::insert_tool_call(conn.conn(), &call_row).map_err(|e| match e {
                TicketError::Duplicate(_) => ToolFailure::new(
                    "idempotency_conflict",
                    "idempotency_key is already used by another call that is still running",
                ),
                other => ToolFailure::new("db_error", other.to_string()),
            })?;
            let dq = mcp_studio_storage::queue::NewDurableJob {
                id: &call_row.id,
                workspace_id,
                idempotency_key: call_row.idempotency_key.as_deref(),
                tool_name: &tool,
                agent_id,
                session_id,
                ticket_id: ticket_id.as_deref(),
                is_idempotent,
                payload_json: &payload_json,
                max_attempts: mcp_studio_storage::queue::DEFAULT_MAX_REPLAY_ATTEMPTS,
                now,
            };
            if mcp_studio_storage::queue::enqueue_checkpoint(conn.conn(), &dq).is_err() {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        let tool_for_guard = tool.clone();
        let job = Job {
            call_id,
            workspace_id: workspace_id.into(),
            tool,
            agent_id: agent_id.to_string(),
            session_id: session_id.map(str::to_string),
            ticket_id,
            args: tool_args,
            deadline_at: now + self.timeout_ms,
        };
        let queue = self
            .queue
            .get()
            .ok_or_else(|| ToolFailure::new("queue_unavailable", "queue has not started"))?;
        let rx = queue
            .submit(job)
            .map_err(|e| ToolFailure::new(e.code(), "backpressure: queue is full"))?;
        let res = rx
            .await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "worker is gone")));
        if let Some(sid) = session_id
            && let Some(err) = self.record_session_guard_outcome(
                workspace_id,
                sid,
                &tool_for_guard,
                args_hash,
                res.is_err(),
                now_ms(),
            )
        {
            return Err(err);
        }
        res
    }

    fn session_guard_violation_to_failure(
        v: mcp_studio_core::policy::SessionGuardViolation,
    ) -> ToolFailure {
        let retry_after_ms = v.retry_after_ms;
        let data = json!({
            "reason": v.reason.as_str(),
            "tool": v.tool,
            "replan_hint": v.replan_hint,
            "cooldown_remaining_ms": v.cooldown_remaining_ms,
            "retry_after_ms": v.retry_after_ms,
            "newly_tripped": v.newly_tripped,
        });
        ToolFailure::new(&v.code, v.message)
            .with_retry_after_ms(retry_after_ms)
            .with_data(data)
    }

    pub fn check_session_guard_admission(
        &self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let res = {
            let mut guard = mcp_studio_core::lock(&self.session_guard);
            guard.check_admission(workspace_id, session_id, tool_name, args_hash, now)
        };
        if let Err(v) = res {
            self.metrics.tools_failed.fetch_add(1, Ordering::Relaxed);
            self.record_ws_metric(workspace_id, |m| {
                m.tools_failed += 1;
                if v.reason == mcp_studio_core::policy::SessionGuardReason::SessionQuotaExceeded {
                    m.quota_exceeded += 1;
                } else if v.newly_tripped {
                    m.circuit_trips += 1;
                }
            });
            return Err(Self::session_guard_violation_to_failure(v));
        }
        Ok(())
    }

    pub fn record_session_guard_outcome(
        &self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        is_error: bool,
        now: i64,
    ) -> Option<ToolFailure> {
        let tripped = {
            let mut guard = mcp_studio_core::lock(&self.session_guard);
            guard.record_outcome(
                workspace_id,
                session_id,
                tool_name,
                args_hash,
                is_error,
                now,
            )
        };
        if let Some(v) = tripped {
            if v.newly_tripped {
                self.record_ws_metric(workspace_id, |m| {
                    m.circuit_trips += 1;
                });
            }
            return Some(Self::session_guard_violation_to_failure(v));
        }
        None
    }

    pub fn inspect_session_breaker(
        &self,
        workspace_id: &str,
        session_id: &str,
        now: i64,
    ) -> mcp_studio_core::policy::SessionBreakerStatus {
        let mut guard = mcp_studio_core::lock(&self.session_guard);
        guard.inspect_session(workspace_id, session_id, now)
    }

    pub fn reset_session_breaker(&self, workspace_id: &str, session_id: &str) -> bool {
        let mut guard = mcp_studio_core::lock(&self.session_guard);
        guard.reset_session(workspace_id, session_id)
    }

    /// Argument router → ticket handlers (sync; SQLite ops are fast, isolated per workspace).
    fn dispatch_args(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        _call_id: &str,
    ) -> Result<Value, ToolFailure> {
        let now = now_ms();
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);

        if requires_ticket_create_delegation(tool) {
            self.require_ticket_create_delegation(workspace_id, session_id, now)?;
        }
        let ws_sym_mode = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new(
                        "db_error",
                        format!("failed to load workspace symbol_source: {e}"),
                    )
                })?
                .map(|w| w.symbol_source)
        };
        if requires_lsp_exec_delegation(tool, ws_sym_mode.as_deref()) {
            self.require_lsp_exec_delegation(workspace_id, session_id, now)?;
        }

        if matches!(
            tool,
            "knowledge.scaffold" | "knowledge.write" | "plan.create" | "ticket.create"
        ) {
            self.require_profiling_gate(workspace_id)?;
        }

        // Tools that touch VirtualEditorManager or filesystem outside DB lock are handled
        // via dedicated helpers so `self.db` and `self.virtual_editor` locks never nest.
        match tool {
            "ticket.check" => {
                return self.handle_ticket_check_sync(workspace_id, agent_id, session_id, args);
            }
            "ticket.update" => {
                return self.handle_ticket_update(workspace_id, agent_id, session_id, args, now);
            }
            "ticket.delete" => return self.handle_ticket_delete(workspace_id, agent_id, args, now),
            "buffer.open" => {
                return self.handle_buffer_open(workspace_id, agent_id, session_id, args, now);
            }
            "buffer.patch" => {
                return self.handle_buffer_patch(workspace_id, agent_id, session_id, args, now);
            }
            "buffer.preview" => {
                return self.handle_buffer_preview(workspace_id, agent_id, args, now);
            }
            "buffer.commit" => {
                return self.handle_buffer_commit(workspace_id, agent_id, session_id, args, now);
            }
            "buffer.discard" => {
                return self.handle_buffer_discard(workspace_id, agent_id, args, now);
            }
            "buffer.provenance" => {
                return self.handle_buffer_provenance(
                    workspace_id,
                    agent_id,
                    session_id,
                    args,
                    now,
                );
            }
            "buffer.branch" | "buffer.branch_drop" | "buffer.branch_promote" => {
                return self.handle_buffer_branch(
                    workspace_id,
                    tool,
                    agent_id,
                    session_id,
                    args,
                    now,
                );
            }
            "virtual.merge" => return self.handle_virtual_merge(workspace_id, agent_id, args, now),
            "file.read" => {
                return self.handle_file_read(workspace_id, session_id, args, now);
            }
            "file.list" => {
                return self.handle_file_list(workspace_id, args);
            }
            "code.grep" => {
                return self.handle_code_grep(workspace_id, args);
            }
            "symbol.list" | "symbol.find" | "symbol.references" => {
                return self.handle_symbol_query(workspace_id, tool, session_id, args);
            }
            "symbol.replace" | "symbol.insert" | "symbol.rename" | "symbol.delete" => {
                return self.handle_symbol_op(workspace_id, tool, agent_id, session_id, args, now);
            }
            "symbol.transform" => {
                return self.handle_symbol_transform(workspace_id, agent_id, session_id, args, now);
            }
            "batch.exec" => {
                return self.handle_batch_exec(workspace_id, agent_id, session_id, args, _call_id);
            }
            "workflow.status" => {
                return self.handle_workflow_status(workspace_id, session_id);
            }
            "profile.get"
            | "profile.set_user"
            | "profile.set_project"
            | "profile.skip"
            | "profile.mark_audit_done"
            | "profile.defer_audit" => {
                return self.handle_profile_tool(workspace_id, tool, session_id, args, now);
            }
            "plan.create" | "plan.update" | "plan.list" | "plan.read" | "plan.validate"
            | "plan.promote" => {
                return self.handle_plan_tool(workspace_id, tool, agent_id, session_id, args, now);
            }
            "knowledge.list" | "knowledge.read" | "knowledge.write" | "knowledge.scaffold" => {
                return self.handle_knowledge_tool(workspace_id, tool, session_id, args, now);
            }
            "asset.list" | "asset.meta" | "asset.read" | "asset.extract" | "asset.video_frames"
            | "asset.copy" => {
                return self.handle_asset_tool(workspace_id, tool, agent_id, session_id, args, now);
            }
            "memory.list" | "memory.read" | "memory.write" | "memory.rename" | "memory.delete"
            | "memory.onboarding" => {
                return self.handle_memory_tool(workspace_id, tool, session_id, args, now);
            }
            "git.status" | "git.diff" | "git.log" | "git.branch_list" => {
                return self.handle_git_tool(workspace_id, tool, agent_id, args, now, false);
            }
            "git.add" | "git.commit" | "git.branch_create" | "git.checkout" | "git.push" => {
                return self.handle_git_tool(workspace_id, tool, agent_id, args, now, true);
            }
            "gh.actions_list" | "gh.actions_view" | "gh.actions_logs" | "gh.pr_list"
            | "gh.pr_view" => {
                return self.handle_gh_tool(workspace_id, tool, agent_id, args, now, false);
            }
            "gh.actions_rerun" | "gh.pr_create" | "gh.pr_comment" => {
                return self.handle_gh_tool(workspace_id, tool, agent_id, args, now, true);
            }
            "cmd.list" => return self.handle_cmd_list(workspace_id),
            "cmd.status" => return self.handle_cmd_status(workspace_id, args),
            "agent_support.create_issue" => {
                return self.execute_agent_support_create_issue(workspace_id, agent_id, args);
            }
            "tools.schema" => {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "tools.schema must be invoked directly via MCP tools/call, not inside batch.exec",
                ));
            }
            _ => {}
        }

        let conn = mcp_studio_core::lock(&self.db);
        let conn = conn.conn();

        // Phase 9 (T-9.4 / D29): auto renew_lease when an active session/agent invokes a tool on its own
        // non-expired, non-held claimed/in_progress ticket (never silently renews an expired or held ticket).
        if let Some(tid) = arg("ticket_id")
            && !matches!(
                tool,
                "ticket.claim" | "ticket.release" | "ticket.extend_claim"
            )
            && let Ok(Some(t)) = repo::get_ticket(conn, workspace_id, &tid)
            && ticket_owned_by(&t, agent_id, session_id)
            && matches!(t.state.as_str(), "claimed" | "in_progress")
            && t.claim_hold_at.is_none()
            && t.claim_paused_at.is_none()
            && t.claim_expires_at.is_none_or(|exp| exp > now)
        {
            let cap_policy =
                mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                    .unwrap_or_default();
            let renew_ttl = match t.effort_estimate.as_str() {
                "xs" => cap_policy.xs_claim_window_ms,
                "s" => cap_policy.s_claim_window_ms,
                "m" | "l" => cap_policy.m_claim_window_ms,
                _ => self.lease_ms,
            };
            let should_renew = t
                .claim_expires_at
                .is_none_or(|exp| exp < now.saturating_add(renew_ttl));
            // Best-effort lease renewal; tool execution continues even if ticket state changed concurrently.
            if should_renew
                && let Err(e) =
                    repo::renew_lease(conn, workspace_id, &tid, agent_id, now, renew_ttl)
            {
                eprintln!(
                    "{}",
                    json!({ "level": "warn", "msg": "failed to renew ticket lease", "workspace_id": workspace_id, "ticket_id": tid, "error": e.to_string() })
                );
            }
        }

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
            "ticket.claim" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let model_override = arg("model_override")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                // Planning-first gate (D22 / T-9.2): when another agent already holds an active
                // ticket in this workspace (parallel multi-agent claim), require `.knowledges`
                // planning artifacts on disk if the workspace has a project_dir.
                if let Some(ref dir) =
                    workspace_project_dir(conn, workspace_id).inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?
                {
                    let ws_kdir =
                        workspace_knowledge_dir(conn, workspace_id).inspect_err(|_| {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        })?;
                    let other_active = repo::list_tickets(conn, workspace_id, None)
                        .unwrap_or_default()
                        .into_iter()
                        .any(|t| {
                            matches!(t.state.as_str(), "claimed" | "in_progress")
                                && !ticket_owned_by(&t, agent_id, session_id)
                        });
                    if other_active && !crate::knowledges::has_planning_artifacts_in(dir, &ws_kdir)
                    {
                        return Err(ToolFailure::new(
                            "planning_gate_blocked",
                            format!(
                                "parallel multi-agent claim requires planning artifacts in {ws_kdir}/ (D22)"
                            ),
                        ));
                    }
                }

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
                        let aliases =
                            mcp_studio_storage::mcp_sessions::alias_map(conn, workspace_id);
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
            "session.alias" => {
                let sid = session_id.ok_or_else(|| {
                    ToolFailure::new(
                        "session_required",
                        "an active MCP session or body session-id is required to set a session alias",
                    )
                })?;
                let raw_alias = arg("alias")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?;
                let alias = mcp_studio_storage::mcp_sessions::normalize_alias(&raw_alias)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let rec = mcp_studio_storage::mcp_sessions::set_alias(
                    conn,
                    workspace_id,
                    sid,
                    &alias,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new("session_not_found", "active session not found or expired")
                })?;
                Ok(json!({
                    "session_id": rec.session_key,
                    "session_source": rec.session_source,
                    "alias": rec.alias,
                    "idle_ttl_ms": rec.idle_ttl_ms,
                    "expires_at": rec.expires_at,
                }))
            }
            "session.set_manifest" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to set a model manifest",
                        )
                    })?;
                let models_arr =
                    args.get("models")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                "models must be an array of model entries",
                            )
                        })?;
                let mut entries = Vec::with_capacity(models_arr.len());
                for (idx, item) in models_arr.iter().enumerate() {
                    let obj = item.as_object().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("models[{idx}] must be an object"),
                        )
                    })?;
                    let req_str = |k: &str| -> Result<String, ToolFailure> {
                        obj.get(k)
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                ToolFailure::new(
                                    "invalid_params",
                                    format!("models[{idx}].{k} is required"),
                                )
                            })
                    };
                    let opt_str = |k: &str| {
                        obj.get(k)
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default()
                    };
                    let model_name = req_str("model_name")?;
                    let provider = req_str("provider")?;
                    let family = req_str("family")?;
                    let raw_effort = opt_str("raw_effort");
                    let effort = match obj.get("effort").and_then(|v| v.as_str()) {
                        Some(raw) if !raw.trim().is_empty() => {
                            mcp_studio_core::capability::ReasoningEffort::parse(raw)
                                .map_err(|e| ToolFailure::new("invalid_params", e))?
                        }
                        _ if !raw_effort.is_empty() => {
                            mcp_studio_storage::capability::normalize_reasoning_effort_from_catalog(
                                conn,
                                &provider,
                                &raw_effort,
                            )
                            .map_err(|e| match e {
                                mcp_studio_storage::capability::CapabilityError::Validation(
                                    msg,
                                ) => ToolFailure::new("invalid_params", msg),
                                mcp_studio_storage::capability::CapabilityError::Db(db) => {
                                    ToolFailure::new("db_error", db.to_string())
                                }
                            })?
                        }
                        _ => mcp_studio_core::capability::ReasoningEffort::Medium,
                    };
                    let context_window = match obj.get("context_window") {
                        None | Some(Value::Null) => 0,
                        Some(v) => v.as_u64().ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!(
                                    "models[{idx}].context_window must be a non-negative integer"
                                ),
                            )
                        })?,
                    };
                    let cost_class = match obj.get("cost_class").and_then(|v| v.as_str()) {
                        None => mcp_studio_core::capability::CostClass::Medium,
                        Some(raw) => mcp_studio_core::capability::CostClass::parse(raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    };
                    let privacy = match obj.get("privacy").and_then(|v| v.as_str()) {
                        None => mcp_studio_core::capability::ModelPrivacy::Cloud,
                        Some(raw) => mcp_studio_core::capability::ModelPrivacy::parse(raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    };
                    entries.push(mcp_studio_core::capability::ModelManifestEntry {
                        model_entry_key: opt_str("model_entry_key"),
                        model_name,
                        provider,
                        family,
                        version: opt_str("version"),
                        effort,
                        raw_effort,
                        context_window,
                        cost_class,
                        privacy,
                        endpoint_hint: opt_str("endpoint_hint"),
                        credential_tag: opt_str("credential_tag"),
                        // Never trust client-supplied verified_on_prem; storage recomputes from allowlist.
                        verified_on_prem: false,
                    });
                }
                let available_window = match arg("available_window") {
                    None => None,
                    Some(raw) => Some(
                        mcp_studio_core::capability::AvailableWindow::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                };
                let (saved, profile) = mcp_studio_storage::capability::set_session_manifest(
                    conn,
                    workspace_id,
                    sid,
                    &entries,
                    available_window,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    mcp_studio_storage::capability::CapabilityError::Validation(msg) => {
                        ToolFailure::new("invalid_params", msg)
                    }
                    mcp_studio_storage::capability::CapabilityError::Db(db) => {
                        ToolFailure::new("db_error", db.to_string())
                    }
                })?;
                let cap_policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .unwrap_or_default();
                let reputations = mcp_studio_storage::reputation::list_session_reputations(
                    conn,
                    workspace_id,
                    &saved,
                )
                .unwrap_or_default();
                let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                    &saved,
                    &reputations,
                    &cap_policy.reputation_policy(),
                    now,
                );
                Ok(json!({
                    "session_id": sid,
                    "available_window": profile.available_window.as_str(),
                    "derived_tier": derived_tier.as_str(),
                    "models": saved,
                }))
            }
            "session.set_env_report" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to set an env report",
                        )
                    })?;
                let env_obj = args
                    .get("env_report")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "env_report must be an object of booleans",
                        )
                    })?;
                let mut env_report = std::collections::BTreeMap::new();
                for (k, v) in env_obj {
                    let b = v.as_bool().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("env_report.{k} must be a boolean"),
                        )
                    })?;
                    env_report.insert(k.clone(), b);
                }
                let available_window = match arg("available_window") {
                    None => None,
                    Some(raw) => Some(
                        mcp_studio_core::capability::AvailableWindow::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                };
                let profile = mcp_studio_storage::capability::set_session_env_report(
                    conn,
                    workspace_id,
                    sid,
                    &env_report,
                    available_window,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    mcp_studio_storage::capability::CapabilityError::Validation(msg) => {
                        ToolFailure::new("invalid_params", msg)
                    }
                    mcp_studio_storage::capability::CapabilityError::Db(db) => {
                        ToolFailure::new("db_error", db.to_string())
                    }
                })?;
                Ok(json!({
                    "session_id": sid,
                    "available_window": profile.available_window.as_str(),
                    "env_report": profile.env_report,
                    "updated_at": profile.updated_at,
                }))
            }
            "session.reputation" => {
                let cap_policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rep_policy = cap_policy.reputation_policy();
                let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
                let scope = match arg("scope")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) if raw == "session" || raw == "workspace" => raw,
                    Some(other) => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            format!("invalid scope '{other}': expected 'session' or 'workspace'"),
                        ));
                    }
                    None => {
                        if clean_sid.is_some() {
                            "session".to_string()
                        } else {
                            "workspace".to_string()
                        }
                    }
                };

                if scope == "session" {
                    let sid = clean_sid.ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required for scope='session'",
                        )
                    })?;
                    let manifest = mcp_studio_storage::capability::get_session_manifest(
                        conn,
                        workspace_id,
                        sid,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let reps = mcp_studio_storage::reputation::list_session_reputations(
                        conn,
                        workspace_id,
                        &manifest,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                        &manifest,
                        &reps,
                        &rep_policy,
                        now,
                    );
                    let mut entries = Vec::with_capacity(manifest.len());
                    for m in &manifest {
                        let rec = mcp_studio_core::reputation::lookup_reputation(&reps, m);
                        let eff = mcp_studio_core::reputation::compute_effective_reputation(
                            rec,
                            &rep_policy,
                            now,
                        );
                        entries.push(json!({
                            "model_entry_key": m.model_entry_key,
                            "model_name": m.model_name,
                            "provider": m.provider,
                            "family": m.family,
                            "version": m.version,
                            "effort": m.effort.as_str(),
                            "tickets_completed": rec.map_or(0, |r| r.tickets_completed),
                            "tickets_rejected": rec.map_or(0, |r| r.tickets_rejected),
                            "disputes_lost": rec.map_or(0, |r| r.disputes_lost),
                            "acceptance_rate": eff.raw_rate,
                            "effective_rate": eff.effective_rate,
                            "total_observations": eff.total_observations,
                            "is_cold_start": eff.is_cold_start,
                            "is_stale": eff.is_stale,
                            "decay_factor": eff.decay_factor,
                            "derived_tier": eff.derived_tier.as_str(),
                            "measured_at": rec.map_or(0, |r| r.measured_at),
                        }));
                    }
                    Ok(json!({
                        "workspace_id": workspace_id,
                        "session_id": sid,
                        "scope": scope,
                        "derived_tier": derived_tier.as_str(),
                        "policy": {
                            "decay_days": rep_policy.decay_days,
                            "cold_start_rate": rep_policy.cold_start_rate,
                            "min_samples": rep_policy.min_samples,
                        },
                        "entries": entries,
                    }))
                } else {
                    let reps = mcp_studio_storage::reputation::list_workspace_reputations(
                        conn,
                        workspace_id,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let mut entries = Vec::with_capacity(reps.len());
                    for rec in &reps {
                        let eff = mcp_studio_core::reputation::compute_effective_reputation(
                            Some(rec),
                            &rep_policy,
                            now,
                        );
                        let key =
                            mcp_studio_core::capability::ModelManifestEntry::canonical_entry_key(
                                &rec.key.provider,
                                &rec.key.family,
                                &rec.key.version,
                                &rec.key.family,
                                rec.key.effort,
                            );
                        entries.push(json!({
                            "model_entry_key": key,
                            "provider": rec.key.provider,
                            "family": rec.key.family,
                            "version": rec.key.version,
                            "effort": rec.key.effort.as_str(),
                            "tickets_completed": rec.tickets_completed,
                            "tickets_rejected": rec.tickets_rejected,
                            "disputes_lost": rec.disputes_lost,
                            "acceptance_rate": eff.raw_rate,
                            "effective_rate": eff.effective_rate,
                            "total_observations": eff.total_observations,
                            "is_cold_start": eff.is_cold_start,
                            "is_stale": eff.is_stale,
                            "decay_factor": eff.decay_factor,
                            "derived_tier": eff.derived_tier.as_str(),
                            "measured_at": rec.measured_at,
                        }));
                    }
                    Ok(json!({
                        "workspace_id": workspace_id,
                        "session_id": clean_sid,
                        "scope": scope,
                        "derived_tier": Value::Null,
                        "policy": {
                            "decay_days": rep_policy.decay_days,
                            "cold_start_rate": rep_policy.cold_start_rate,
                            "min_samples": rep_policy.min_samples,
                        },
                        "entries": entries,
                    }))
                }
            }
            "dispute.open" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to open a dispute",
                        )
                    })?;
                let subject_ticket_id = arg("subject_ticket_id").ok_or_else(|| {
                    ToolFailure::new("invalid_params", "subject_ticket_id is required")
                })?;
                let raw_scope = arg("scope_kind")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "scope_kind is required"))?;
                let scope_kind = mcp_studio_core::disputes::DisputeScopeKind::parse(&raw_scope)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let pos_a_val = args
                    .get("position_a")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "position_a is required"))?;
                let position_a: mcp_studio_core::disputes::DisputePosition =
                    serde_json::from_value(pos_a_val.clone()).map_err(|e| {
                        ToolFailure::new("invalid_params", format!("invalid position_a: {e}"))
                    })?;
                let position_b: Option<mcp_studio_core::disputes::DisputePosition> =
                    match args.get("position_b") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                            ToolFailure::new("invalid_params", format!("invalid position_b: {e}"))
                        })?),
                    };
                let d = mcp_studio_storage::disputes::open_dispute(
                    conn,
                    workspace_id,
                    &mcp_studio_storage::disputes::OpenDisputeInput {
                        subject_ticket_id,
                        opened_by_session_id: sid.to_string(),
                        scope_kind,
                        wave_key: arg("wave_key"),
                        issue_fingerprint: arg("issue_fingerprint"),
                        position_a,
                        position_b,
                    },
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                Ok(json!({
                    "dispute_id": d.id,
                    "ticket_id": d.subject_ticket_id,
                    "state": d.state.as_str(),
                    "frozen_only_ticket": true,
                    "dispute": crate::disputes_api::dispute_record_json(&d),
                }))
            }
            "dispute.vote" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to vote on a dispute",
                        )
                    })?;
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let raw_vote = arg("vote")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "vote is required"))?;
                let vote = mcp_studio_core::disputes::VoteChoice::parse(&raw_vote)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let rationale = arg("rationale")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "rationale is required"))?;
                let evidence_refs: Vec<String> = args
                    .get("evidence_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let (vote_rec, tally_res) = mcp_studio_storage::disputes::cast_vote(
                    conn,
                    workspace_id,
                    &mcp_studio_storage::disputes::CastVoteInput {
                        dispute_id,
                        session_key: sid.to_string(),
                        vote,
                        rationale,
                        evidence_refs,
                    },
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                Ok(json!({
                    "dispute_id": tally_res.dispute.id,
                    "ticket_id": tally_res.dispute.subject_ticket_id,
                    "state": tally_res.dispute.state.as_str(),
                    "resolution": tally_res.dispute.resolution.map(mcp_studio_core::disputes::DisputeResolution::as_str),
                    "final": tally_res.dispute.final_flag,
                    "vote": crate::disputes_api::dispute_vote_json(&vote_rec),
                    "dispute": crate::disputes_api::dispute_record_json(&tally_res.dispute),
                    "votes": tally_res.votes.iter().map(crate::disputes_api::dispute_vote_json).collect::<Vec<_>>(),
                    "tally": tally_res.tally,
                }))
            }
            "dispute.list" => {
                let state_filter = match arg("state")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
                {
                    Some(raw) => Some(
                        mcp_studio_core::disputes::DisputeState::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                    None => None,
                };
                let ticket_filter = arg("subject_ticket_id")
                    .or_else(|| arg("ticket_id"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let since_ts = args.get("since_ts").and_then(|v| v.as_i64());
                let last_seen_id = arg("last_seen_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(50)
                    .clamp(1, 200);
                let policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .unwrap_or_default();
                let disputes = mcp_studio_storage::disputes::list_disputes(
                    conn,
                    workspace_id,
                    state_filter,
                    ticket_filter.as_deref(),
                    since_ts,
                    limit,
                )
                .map_err(fail_dispute)?;
                let mut items = Vec::with_capacity(disputes.len());
                for d in &disputes {
                    let votes =
                        mcp_studio_storage::disputes::list_dispute_votes(conn, workspace_id, &d.id)
                            .map_err(fail_dispute)?;
                    let ballots: Vec<mcp_studio_core::disputes::BallotSnapshot> = votes
                        .iter()
                        .map(mcp_studio_storage::disputes::DisputeVoteRecord::as_ballot)
                        .collect();
                    let tally = mcp_studio_core::disputes::evaluate_tally(
                        &ballots,
                        d.voting_closes_at,
                        policy.dispute_quorum_min_voters,
                        now,
                    );
                    items.push(json!({
                        "dispute": crate::disputes_api::dispute_record_json(d),
                        "votes": votes.iter().map(crate::disputes_api::dispute_vote_json).collect::<Vec<_>>(),
                        "tally": tally,
                    }));
                }
                let catchup = mcp_studio_storage::disputes::list_governance_events(
                    conn,
                    Some(workspace_id),
                    since_ts,
                    last_seen_id.as_deref(),
                    limit,
                )
                .map_err(fail_dispute)?;
                let latest_event_id = catchup.last().map(|e| e.id.clone());
                let latest_event_ts = catchup.last().map(|e| e.created_at);
                Ok(json!({
                    "workspace_id": workspace_id,
                    "disputes": items,
                    "catchup_events": catchup.iter().map(crate::disputes_api::governance_event_json).collect::<Vec<_>>(),
                    "cursor": {
                        "latest_event_id": latest_event_id,
                        "latest_event_ts": latest_event_ts,
                    },
                }))
            }
            "dispute.resolve" => {
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let requested = match arg("resolution")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => Some(
                        mcp_studio_core::disputes::DisputeResolution::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                    None => None,
                };
                let reason = arg("reason")
                    .or_else(|| arg("rationale"))
                    .unwrap_or_default();
                let res = mcp_studio_storage::disputes::resolve_dispute(
                    conn,
                    workspace_id,
                    &dispute_id,
                    true,
                    requested,
                    &reason,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                let mut v = crate::disputes_api::dispute_tally_result_json(&res);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("dispute_id".to_string(), json!(res.dispute.id));
                    obj.insert(
                        "ticket_id".to_string(),
                        json!(res.dispute.subject_ticket_id),
                    );
                    obj.insert("state".to_string(), json!(res.dispute.state.as_str()));
                    obj.insert(
                        "resolution".to_string(),
                        json!(
                            res.dispute
                                .resolution
                                .map(mcp_studio_core::disputes::DisputeResolution::as_str)
                        ),
                    );
                    obj.insert("final".to_string(), json!(res.dispute.final_flag));
                }
                Ok(v)
            }
            "dispute.disagree_and_commit" => {
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let rationale = arg("rationale")
                    .or_else(|| arg("reason"))
                    .ok_or_else(|| ToolFailure::new("invalid_params", "rationale is required"))?;
                let res = mcp_studio_storage::disputes::disagree_and_commit(
                    conn,
                    workspace_id,
                    &dispute_id,
                    true,
                    &rationale,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                let mut v = crate::disputes_api::dispute_tally_result_json(&res);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("dispute_id".to_string(), json!(res.dispute.id));
                    obj.insert(
                        "ticket_id".to_string(),
                        json!(res.dispute.subject_ticket_id),
                    );
                    obj.insert("state".to_string(), json!(res.dispute.state.as_str()));
                    obj.insert(
                        "resolution".to_string(),
                        json!(
                            res.dispute
                                .resolution
                                .map(mcp_studio_core::disputes::DisputeResolution::as_str)
                        ),
                    );
                    obj.insert("final".to_string(), json!(res.dispute.final_flag));
                }
                Ok(v)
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
            "job.start" => {
                let program = arg("program")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "program is required"))?;
                if !self.is_job_command_allowed(workspace_id, &program) {
                    self.record_ws_metric(workspace_id, |m| {
                        m.policy_denied += 1;
                    });
                    return Err(ToolFailure::new(
                        "policy_denied",
                        format!("program '{program}' is not allowed by workspace command policy"),
                    ));
                }
                let cmd_args: Vec<String> = args
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_i64());
                let label = arg("label");
                let raw_dir = self
                    .load_workspace_required(conn, workspace_id, "for job cwd")?
                    .project_dir;
                let cwd = (!raw_dir.trim().is_empty()).then(|| PathBuf::from(raw_dir));
                if let Some(ref dir) = cwd
                    && !self.trusted_dir_projects.is_empty()
                {
                    mcp_studio_core::policy::validate_project_dir(dir, &self.trusted_dir_projects)
                        .map_err(|e| ToolFailure::new("untrusted_dir", e.to_string()))?;
                }
                let snap = self
                    .jobs
                    .start_command(mcp_studio_core::jobs::StartCommandReq {
                        workspace_id: workspace_id.to_string(),
                        agent_id: agent_id.to_string(),
                        program,
                        args: cmd_args,
                        cwd,
                        label,
                        timeout_ms,
                    })
                    .map_err(map_job_err)?;
                Ok(json!({
                    "job_id": snap.id,
                    "status": snap.status.as_str(),
                    "label": snap.label,
                    "timeout_ms": snap.timeout_ms,
                    "poll_after_ms": mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS,
                }))
            }
            "job.status" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
                let snap = self.jobs.status(workspace_id, &jid).map_err(map_job_err)?;
                Ok(job_snapshot_json(&snap, false))
            }
            "job.log" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
                let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or(mcp_studio_core::jobs::DEFAULT_JOB_LOG_LIMIT_BYTES);
                let page = self
                    .jobs
                    .read_log(workspace_id, &jid, offset, limit)
                    .map_err(map_job_err)?;
                Ok(json!({
                    "job_id": page.job_id,
                    "status": page.status.as_str(),
                    "offset": page.offset,
                    "next_offset": page.next_offset,
                    "base_offset": page.base_offset,
                    "total_bytes": page.total_bytes,
                    "has_more": page.has_more,
                    "eof": page.eof,
                    "truncated_before": page.truncated_before,
                    "chunk": page.chunk,
                }))
            }
            "job.cancel" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
                let snap = self.jobs.cancel(workspace_id, &jid).map_err(map_job_err)?;
                Ok(job_snapshot_json(&snap, false))
            }
            "job.list" => {
                let status = arg("status");
                let list = self.jobs.list(workspace_id, status.as_deref());
                Ok(json!({
                    "jobs": list.iter().map(|s| job_snapshot_json(s, false)).collect::<Vec<_>>()
                }))
            }

            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }

    // Internal helper shared by `handle_ticket_check_async` and `handle_ticket_check_sync`;
    // a one-off struct would only wrap four immediately destructured values.
    #[allow(clippy::type_complexity)]
    fn load_ticket_check_context(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
    ) -> Result<
        (
            Vec<repo::Ticket>,
            Vec<repo::Notice>,
            Vec<Value>,
            Option<String>,
        ),
        ToolFailure,
    > {
        let conn = mcp_studio_core::lock(&self.db);
        let conn = conn.conn();
        let all_tickets = repo::list_tickets(conn, workspace_id, None).map_err(fail)?;
        let owned_tickets: Vec<repo::Ticket> = all_tickets
            .into_iter()
            .filter(|t| ticket_owned_by(t, agent_id, session_id))
            .collect();
        let owned: Vec<String> = owned_tickets.iter().map(|t| t.id.clone()).collect();
        let notices = repo::pending_notices(conn, workspace_id, &owned).map_err(fail)?;
        let mut stale = Vec::new();
        for t in &owned {
            stale.extend(repo::commit_stale_check(conn, workspace_id, t, &[]).map_err(fail)?);
        }
        let project_dir = mcp_studio_storage::workspaces::get(conn, workspace_id)
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
            .map(|ws| ws.project_dir);
        Ok((owned_tickets, notices, stale, project_dir))
    }

    fn finalize_ticket_check_diagnostics(
        &self,
        workspace_id: &str,
        proj_dir: &std::path::Path,
        owned_tickets: &[repo::Ticket],
        args: &Value,
        detected_tool: String,
        raw_text: &str,
    ) -> (
        String,
        Vec<crate::diagnostics_parser::StructuredDiagnostic>,
        usize,
        usize,
        usize,
        bool,
    ) {
        let (parsed_tool, mut diags) =
            crate::diagnostics_parser::parse_auto(Some(detected_tool.as_str()), raw_text, proj_dir);
        let effective_tool = if parsed_tool == "auto" {
            detected_tool
        } else {
            parsed_tool.to_string()
        };

        let mut path_filter: std::collections::HashSet<String> = args
            .get("paths")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|p| crate::diagnostics_parser::normalize_diag_path(p, proj_dir))
                    .collect()
            })
            .unwrap_or_default();

        if args
            .get("scope_to_ticket")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            for t in owned_tickets {
                for ft in repo::parse_ticket_files(&t.files_json) {
                    path_filter.insert(crate::diagnostics_parser::normalize_diag_path(
                        &ft.path, proj_dir,
                    ));
                }
            }
        }

        if !path_filter.is_empty() {
            diags.retain(|d| path_filter.contains(&d.file));
        }

        {
            let conn = mcp_studio_core::lock(&self.db);
            crate::diagnostics_parser::enrich_diagnostics_with_symbols(
                conn.conn(),
                workspace_id,
                proj_dir,
                &mut diags,
            );
        }

        let total = diags.len();
        let errors = diags.iter().filter(|d| d.severity == "error").count();
        let warnings = diags.iter().filter(|d| d.severity == "warning").count();
        let max_diags = args
            .get("max_diagnostics")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 200))
            .unwrap_or(50);
        let truncated = diags.len() > max_diags;
        if truncated {
            diags.truncate(max_diags);
        }
        (effective_tool, diags, total, errors, warnings, truncated)
    }

    fn start_go_test_job(
        &self,
        workspace_id: &str,
        agent_id: &str,
        proj_dir: &std::path::Path,
        args: &Value,
    ) -> Result<mcp_studio_core::jobs::JobSnapshot, ToolFailure> {
        if !self.is_job_command_allowed(workspace_id, "go") {
            self.record_ws_metric(workspace_id, |m| {
                m.policy_denied += 1;
            });
            return Err(ToolFailure::new(
                "policy_denied",
                "program 'go' is not allowed by workspace command policy",
            ));
        }
        if !self.trusted_dir_projects.is_empty() {
            mcp_studio_core::policy::validate_project_dir(proj_dir, &self.trusted_dir_projects)
                .map_err(|e| ToolFailure::new("untrusted_dir", e.to_string()))?;
        }
        let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_i64());
        self.jobs
            .start_command(mcp_studio_core::jobs::StartCommandReq {
                workspace_id: workspace_id.to_string(),
                agent_id: agent_id.to_string(),
                program: "go".to_string(),
                args: vec!["test".to_string(), "./...".to_string()],
                cwd: Some(proj_dir.to_path_buf()),
                label: Some("ticket.check: go test ./...".to_string()),
                timeout_ms,
            })
            .map_err(map_job_err)
    }

    async fn handle_ticket_check_async(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let (owned_tickets, notices, stale, raw_proj_dir_opt) =
            self.load_ticket_check_context(workspace_id, agent_id, session_id)?;

        let run_check = args
            .get("run_check")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let run_tests = args
            .get("run_tests")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let checker_hint = args
            .get("checker")
            .and_then(|v| v.as_str())
            .map(String::from);
        let raw_output = args
            .get("raw_output")
            .and_then(|v| v.as_str())
            .map(String::from);

        if !(run_check || checker_hint.is_some() || raw_output.is_some() || run_tests) {
            return Ok(json!({
                "notices": notices.iter().map(notice_json).collect::<Vec<_>>(),
                "stale": stale,
            }));
        }

        let raw_proj_dir =
            raw_proj_dir_opt.ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
        let proj_dir = PathBuf::from(&raw_proj_dir);
        let _claim_pause =
            ClaimPauseGuard::for_owned_tickets(self, workspace_id, agent_id, session_id, now_ms());

        let (detected_tool, raw_text) = if let Some(raw) = raw_output {
            let (label, _) =
                crate::diagnostics_parser::parse_auto(checker_hint.as_deref(), &raw, &proj_dir);
            (label.to_string(), raw)
        } else {
            if raw_proj_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let dir_for_task = proj_dir.clone();
            let hint_for_task = checker_hint.clone();
            let (tool_label, output) = tokio::task::spawn_blocking(move || {
                crate::diagnostics_parser::run_workspace_checker(
                    &dir_for_task,
                    hint_for_task.as_deref(),
                )
            })
            .await
            .map_err(|e| ToolFailure::new("checker_failed", format!("checker worker failed: {e}")))?
            .map_err(|e| ToolFailure::new("checker_failed", e))?;
            (tool_label.to_string(), output)
        };

        let (effective_tool, diags, total, errors, warnings, truncated) = self
            .finalize_ticket_check_diagnostics(
                workspace_id,
                &proj_dir,
                &owned_tickets,
                args,
                detected_tool,
                &raw_text,
            );

        let mut resp = json!({
            "notices": notices.iter().map(notice_json).collect::<Vec<_>>(),
            "stale": stale,
            "diagnostics": diags,
            "diagnostic_summary": {
                "checker": effective_tool,
                "total": total,
                "errors": errors,
                "warnings": warnings,
                "truncated": truncated,
            }
        });

        if run_tests && effective_tool == "go" {
            if raw_proj_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let test_job_json = if errors > 0 {
                json!({
                    "skipped": true,
                    "reason": "skipped go test ./... because go build reported compile errors",
                })
            } else {
                let snap = self.start_go_test_job(workspace_id, agent_id, &proj_dir, args)?;
                let wait_for_tests = args
                    .get("wait_for_tests")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if wait_for_tests {
                    let max_wait_ms = args
                        .get("max_wait_ms")
                        .and_then(|v| v.as_u64())
                        .map(|ms| ms.clamp(100, 120_000))
                        .unwrap_or(15_000);
                    let (waited, heartbeat) = self
                        .jobs
                        .wait(workspace_id, &snap.id, Some(max_wait_ms))
                        .await
                        .map_err(map_job_err)?;
                    job_snapshot_json(&waited, heartbeat)
                } else {
                    json!({
                        "job_id": snap.id,
                        "status": snap.status.as_str(),
                        "label": snap.label,
                        "timeout_ms": snap.timeout_ms,
                        "poll_after_ms": mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS,
                    })
                }
            };
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("test_job".to_string(), test_job_json);
            }
        }

        Ok(resp)
    }

    /// Synchronous fallback used when `ticket.check` is invoked inside `batch.exec`.
    fn handle_ticket_check_sync(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let (owned_tickets, notices, stale, raw_proj_dir_opt) =
            self.load_ticket_check_context(workspace_id, agent_id, session_id)?;

        let run_check = args
            .get("run_check")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let run_tests = args
            .get("run_tests")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let checker_hint = args
            .get("checker")
            .and_then(|v| v.as_str())
            .map(String::from);
        let raw_output = args
            .get("raw_output")
            .and_then(|v| v.as_str())
            .map(String::from);

        if !(run_check || checker_hint.is_some() || raw_output.is_some() || run_tests) {
            return Ok(json!({
                "notices": notices.iter().map(notice_json).collect::<Vec<_>>(),
                "stale": stale,
            }));
        }

        let raw_proj_dir =
            raw_proj_dir_opt.ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
        let proj_dir = PathBuf::from(&raw_proj_dir);
        let (detected_tool, raw_text) = if let Some(raw) = raw_output {
            let (label, _) =
                crate::diagnostics_parser::parse_auto(checker_hint.as_deref(), &raw, &proj_dir);
            (label.to_string(), raw)
        } else {
            if raw_proj_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let (tool_label, output) = crate::diagnostics_parser::run_workspace_checker(
                &proj_dir,
                checker_hint.as_deref(),
            )
            .map_err(|e| ToolFailure::new("checker_failed", e))?;
            (tool_label.to_string(), output)
        };

        let (effective_tool, diags, total, errors, warnings, truncated) = self
            .finalize_ticket_check_diagnostics(
                workspace_id,
                &proj_dir,
                &owned_tickets,
                args,
                detected_tool,
                &raw_text,
            );

        let mut resp = json!({
            "notices": notices.iter().map(notice_json).collect::<Vec<_>>(),
            "stale": stale,
            "diagnostics": diags,
            "diagnostic_summary": {
                "checker": effective_tool,
                "total": total,
                "errors": errors,
                "warnings": warnings,
                "truncated": truncated,
            }
        });

        if run_tests && effective_tool == "go" {
            if raw_proj_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let test_job_json = if errors > 0 {
                json!({
                    "skipped": true,
                    "reason": "skipped go test ./... because go build reported compile errors",
                })
            } else {
                let snap = self.start_go_test_job(workspace_id, agent_id, &proj_dir, args)?;
                json!({
                    "job_id": snap.id,
                    "status": snap.status.as_str(),
                    "label": snap.label,
                    "timeout_ms": snap.timeout_ms,
                    "poll_after_ms": mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS,
                })
            };
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("test_job".to_string(), test_job_json);
            }
        }

        Ok(resp)
    }

    async fn handle_job_wait(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let jid = args
            .get("job_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
        let max_wait_ms = args.get("max_wait_ms").and_then(|v| v.as_u64());
        let _claim_pause =
            ClaimPauseGuard::for_owned_tickets(self, workspace_id, agent_id, session_id, now_ms());
        let (snap, heartbeat) = self
            .jobs
            .wait(workspace_id, jid, max_wait_ms)
            .await
            .map_err(map_job_err)?;
        Ok(job_snapshot_json(&snap, heartbeat))
    }
}

/// RAII guard that pauses claim deadlines for active tickets during in-flight `buffer.commit`
/// or `job.wait` calls and shifts `claim_expires_at` forward when the operation finishes (I2-C.3).
pub(super) struct ClaimPauseGuard<'a> {
    rt: &'a ToolRuntime,
    workspace_id: String,
    ticket_ids: Vec<String>,
}

impl<'a> ClaimPauseGuard<'a> {
    pub(super) fn for_ticket(
        rt: &'a ToolRuntime,
        workspace_id: &str,
        ticket_id: &str,
        now: i64,
    ) -> Self {
        let mut paused = Vec::new();
        {
            let conn = mcp_studio_core::lock(&rt.db);
            if repo::pause_claim_timer(conn.conn(), workspace_id, ticket_id, now).unwrap_or(false) {
                paused.push(ticket_id.to_string());
            }
        }
        Self {
            rt,
            workspace_id: workspace_id.to_string(),
            ticket_ids: paused,
        }
    }

    pub(super) fn for_owned_tickets(
        rt: &'a ToolRuntime,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Self {
        let mut paused = Vec::new();
        {
            let conn = mcp_studio_core::lock(&rt.db);
            if let Ok(list) = repo::list_tickets(conn.conn(), workspace_id, None) {
                for t in list {
                    if matches!(t.state.as_str(), "claimed" | "in_progress" | "unfinished")
                        && ticket_owned_by(&t, agent_id, session_id)
                        && repo::pause_claim_timer(conn.conn(), workspace_id, &t.id, now)
                            .unwrap_or(false)
                    {
                        paused.push(t.id);
                    }
                }
            }
        }
        Self {
            rt,
            workspace_id: workspace_id.to_string(),
            ticket_ids: paused,
        }
    }
}

impl Drop for ClaimPauseGuard<'_> {
    fn drop(&mut self) {
        if self.ticket_ids.is_empty() {
            return;
        }
        let now = now_ms();
        let conn = mcp_studio_core::lock(&self.rt.db);
        for tid in &self.ticket_ids {
            if let Err(e) = repo::resume_claim_timer(conn.conn(), &self.workspace_id, tid, now) {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to resume claim timer after in-flight operation",
                        "workspace_id": self.workspace_id,
                        "ticket_id": tid,
                        "error": e.to_string(),
                    })
                );
            }
        }
    }
}

fn map_job_err(e: mcp_studio_core::jobs::JobError) -> ToolFailure {
    use mcp_studio_core::jobs::JobError;
    match e {
        JobError::InvalidCommand(m) => ToolFailure::new("invalid_params", m),
        JobError::CapacityReached | JobError::WorkspaceLimitReached => {
            ToolFailure::new("queue_full", e.to_string())
        }
        JobError::NotFound => ToolFailure::new("not_found", e.to_string()),
    }
}

fn job_snapshot_json(s: &mcp_studio_core::jobs::JobSnapshot, heartbeat: bool) -> Value {
    json!({
        "job_id": s.id,
        "label": s.label,
        "status": s.status.as_str(),
        "heartbeat": heartbeat,
        "exit_code": s.exit_code,
        "elapsed_ms": s.elapsed_ms,
        "last_heartbeat_ms": s.last_heartbeat_ms,
        "timeout_ms": s.timeout_ms,
        "output_tail": s.output_tail,
        "output_truncated": s.output_truncated,
        "error": s.error,
        "poll_after_ms": if s.status.is_terminal() { Value::Null } else { json!(mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS) },
    })
}

/// True when the tool or workspace mode triggers external LSP sidecar execution.
pub fn requires_lsp_exec_delegation(tool: &str, symbol_source_mode: Option<&str>) -> bool {
    symbol_source_mode.is_some_and(|m| m.eq_ignore_ascii_case("lsp"))
        && matches!(
            tool,
            "ticket.create"
                | "ticket.request"
                | "ticket.approve_request"
                | "plan.validate"
                | "plan.promote"
                | "buffer.commit"
                | "symbol.list"
                | "symbol.find"
                | "symbol.references"
                | "symbol.replace"
                | "symbol.insert_before"
                | "symbol.insert_after"
                | "symbol.rename"
                | "symbol.delete"
        )
}

/// Outcome error for [`ToolRuntime::check_workspace_quota`], distinguishing quota exhaustion from DB failure (`T-SH.4`).
#[derive(Debug)]
pub enum QuotaCheckError {
    Exceeded(mcp_studio_core::policy::QuotaViolation),
    Db(ToolFailure),
}

pub(crate) fn can_knowledge_write_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check knowledge.write delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

pub(crate) fn can_ticket_create_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check ticket.create delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

pub(crate) fn can_exec_lsp_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_lsp_exec_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check lsp_exec delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

/// Gate optional `symbol_source = "auto"` LSP sidecars under memory pressure (`D48`) while
/// preserving explicit `symbol_source = "lsp"` for sessions with `lsp_exec` delegation (`D44`, `K-LSP-05`).
/// Build a symbol resolver for manifest target validation that avoids cold-starting an LSP
/// sidecar in `Auto` mode (reusing an already-warm session when permitted), while keeping
/// explicit `Lsp` mode enabled for delegated sessions (`D44`, `T-SH.9`).
pub(super) fn manifest_symbol_resolver(
    mode: mcp_studio_ast_engine::SymbolSourceMode,
    dir: &std::path::Path,
    rel_path: &str,
    lsp_allowed: bool,
) -> mcp_studio_ast_engine::CompositeSymbolSource {
    let resolver = mcp_studio_ast_engine::CompositeSymbolSource::new(mode, dir)
        .with_lsp_allowed(lsp_allowed)
        .with_file_path(rel_path);
    let use_lsp = lsp_allowed
        && (matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp) || resolver.is_lsp_warm());
    resolver.with_lsp_allowed(use_lsp)
}

pub(crate) fn effective_lsp_allowed_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    mode: mcp_studio_ast_engine::SymbolSourceMode,
    pressure: mcp_studio_core::resources::PressureLevel,
    now: i64,
) -> Result<bool, ToolFailure> {
    if matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Auto)
        && !pressure.allow_auto_lsp_sidecar()
    {
        return Ok(false);
    }
    can_exec_lsp_conn(conn, workspace_id, session_id, now)
}

impl ToolRuntime {
    pub fn can_exec_lsp(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<bool, ToolFailure> {
        match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_exec_lsp_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })
            }
            _ => Ok(false),
        }
    }

    /// Pressure-aware LSP sidecar gate: restricts only `SymbolSourceMode::Auto` via
    /// [`PressureLevel::allow_auto_lsp_sidecar`] and leaves explicit `SymbolSourceMode::Lsp`
    /// active for delegated sessions (`K-LSP-05`).
    pub(crate) fn effective_lsp_allowed(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        mode: mcp_studio_ast_engine::SymbolSourceMode,
        now: i64,
    ) -> Result<bool, ToolFailure> {
        if matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Auto)
            && !self.governor.level().allow_auto_lsp_sidecar()
        {
            return Ok(false);
        }
        self.can_exec_lsp(workspace_id, session_id, now)
    }

    pub fn require_lsp_exec_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        if !self.can_exec_lsp(workspace_id, session_id, now)? {
            return Err(ToolFailure::new(
                "lsp_not_delegated",
                "session does not have lsp_exec delegation (required for LSP execution); grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }

    pub(super) fn require_knowledge_write_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let delegated = match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_knowledge_write_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(
                    |_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    },
                )?
            }
            _ => false,
        };
        if !delegated {
            return Err(ToolFailure::new(
                "knowledge_write_not_delegated",
                "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }

    fn require_ticket_create_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let delegated = match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_ticket_create_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(
                    |_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    },
                )?
            }
            _ => false,
        };
        if !delegated {
            return Err(ToolFailure::new(
                "ticket_create_not_delegated",
                "session does not have ticket.create delegation (required for ticket.create/delete/freeze and plan.create/update/promote); grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }

    fn handle_ticket_update(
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

    fn handle_ticket_delete(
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

fn workspace_project_dir(
    conn: &rusqlite::Connection,
    workspace_id: &str,
) -> Result<Option<PathBuf>, ToolFailure> {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .map(|opt| {
            opt.map(|w| w.project_dir)
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
        })
        .map_err(|e| {
            ToolFailure::new(
                "db_error",
                format!("failed to load workspace project_dir: {e}"),
            )
        })
}

fn workspace_knowledge_dir(
    conn: &rusqlite::Connection,
    workspace_id: &str,
) -> Result<String, ToolFailure> {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .map(|opt| {
            opt.map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
                .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string())
        })
        .map_err(|e| {
            ToolFailure::new(
                "db_error",
                format!("failed to load workspace knowledge_dir: {e}"),
            )
        })
}

fn resolve_effective_file_targets(ticket: &repo::Ticket, args: &Value) -> Vec<domain::FileTarget> {
    let parsed = repo::parse_ticket_files(&ticket.files_json);
    if !parsed.is_empty() {
        return parsed;
    }
    let scope_entries = args
        .get("scope_json")
        .or_else(|| args.get("scope"))
        .map(parse_scope_entries)
        .unwrap_or_default();
    scope_entries
        .into_iter()
        .map(|path| domain::FileTarget {
            op: domain::FileOp::Update,
            path,
            symbol: None,
        })
        .collect()
}

fn ensure_ticket_lock(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    ticket_id: &str,
    path: &str,
    symbol: &str,
) -> Result<(), ToolFailure> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT ticket_id FROM ticket_locks WHERE workspace_id = ?1 AND path = ?2 AND symbol = ?3",
            params![workspace_id, path, symbol],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
    if existing.as_deref() == Some(ticket_id) {
        return Ok(());
    }
    repo::add_lock(conn, workspace_id, ticket_id, path, symbol).map_err(|e| match e {
        TicketError::Duplicate(msg) => ToolFailure::new("lock_conflict", msg),
        other => fail(other),
    })
}

fn verify_ticket_holds_lock(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    ticket_id: &str,
    path: &str,
    lock_symbol: &str,
) -> Result<(), ToolFailure> {
    // Check if ticket holds a whole-file lock `(path, "")` or matching symbol lock on `path`.
    let held_symbols: Vec<String> = if let Ok(mut stmt) = conn.prepare(
        "SELECT symbol FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 AND path = ?3",
    ) && let Ok(rows) =
        stmt.query_map(params![workspace_id, ticket_id, path], |r| r.get(0))
    {
        rows.flatten().collect()
    } else {
        Vec::new()
    };

    if held_symbols.iter().any(|s| s.is_empty()) {
        return Ok(());
    }
    if !lock_symbol.is_empty() && held_symbols.iter().any(|s| s == lock_symbol) {
        return Ok(());
    }
    if lock_symbol.is_empty() && !held_symbols.is_empty() {
        // Symbol-locked files reject whole-file edits in VirtualEditorManager with a descriptive error.
        return Ok(());
    }
    Err(ToolFailure::new(
        "scope_denied",
        if lock_symbol.is_empty() {
            format!("ticket '{ticket_id}' does not hold a lock on '{path}'")
        } else {
            format!("ticket '{ticket_id}' does not hold a lock on '{path}#{lock_symbol}'")
        },
    ))
}

/// Truncate `text` safely at a UTF-8 character boundary within `max_chars` (`T-10.4`).
pub fn truncate_utf8_chars(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_string(), false);
    }
    let suffix = format!("...[truncated to {max_chars} chars]");
    let keep = max_chars.saturating_sub(suffix.chars().count());
    let prefix: String = text.chars().take(keep).collect();
    (format!("{prefix}{suffix}"), true)
}

fn parse_scope_entries(val: &Value) -> Vec<String> {
    match val {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => match serde_json::from_str::<Vec<String>>(s) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "invalid JSON string for scope entries; ignoring",
                        "error": e.to_string(),
                    })
                );
                Vec::new()
            }
        }
        .into_iter()
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect(),
        _ => Vec::new(),
    }
}

fn path_in_scope(rel_path: &str, scope: &[String]) -> bool {
    let norm = rel_path.trim().trim_start_matches("./");
    for entry in scope {
        let e = entry.trim().trim_start_matches("./").trim_end_matches('/');
        if e.is_empty() {
            continue;
        }
        if e == "*" || norm == e || norm.starts_with(&format!("{e}/")) {
            return true;
        }
    }
    false
}

fn operator_note_json(n: &repo::TicketNote) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "author": n.author,
        "category": n.category,
        "note": n.note,
        "acked_by_agent": n.acked_by_agent,
        "acked_at": n.acked_at,
        "created_at": n.created_at,
        "instruction": "Operator sent an early-action note. Call ticket.read to review context and adjust before your next mutation or commit.",
    })
}

/// Strict session-level ownership check (D29 / T-9.9):
/// when both caller and ticket carry a session ID, the session IDs MUST match —
/// even if the same agent/token opened two different sessions.
fn ticket_owned_by(t: &repo::Ticket, agent_id: &str, session_id: Option<&str>) -> bool {
    match (session_id, t.mcp_session_id.as_deref()) {
        (Some(caller_sid), Some(ticket_sid)) => caller_sid == ticket_sid,
        _ => t.owner_agent.as_deref() == Some(agent_id),
    }
}

/// Unacked operator notes piggybacked on every `tools/call` response (`_operator_notes`, D27 / T-9.3 / D29).
pub fn pending_operator_notes_for_workspace(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Vec<Value> {
    let conn = mcp_studio_core::lock(&rt.db);
    let ticket_ids: Vec<String> = repo::list_tickets(conn.conn(), workspace_id, None)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            !matches!(t.state.as_str(), "done" | "cancelled")
                && (ticket_owned_by(t, agent_id, session_id) || t.owner_agent.is_none())
        })
        .map(|t| t.id)
        .collect();
    repo::pending_ticket_notes(conn.conn(), workspace_id, &ticket_ids)
        .unwrap_or_default()
        .iter()
        .map(operator_note_json)
        .collect()
}

/// Notices piggybacked, isolated per workspace & session (D23, T-3.9, A9 background jobs, D29).
#[cfg(test)]
pub fn pending_notices_for_workspace(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
) -> Vec<Value> {
    pending_notices_for_workspace_with_session(rt, workspace_id, agent_id, None)
}

pub fn pending_notices_for_workspace_with_session(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Vec<Value> {
    let mut out: Vec<Value> = {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        let is_lead = match can_ticket_create_conn(conn.conn(), workspace_id, session_id, now) {
            Ok(v) => v,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to check ticket.create delegation for pending notices",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                false
            }
        };
        let owned: Vec<String> = repo::list_tickets(conn.conn(), workspace_id, None)
            .unwrap_or_default()
            .into_iter()
            .filter(|t| {
                ticket_owned_by(t, agent_id, session_id)
                    || (session_id.is_some() && t.created_by_session_id.as_deref() == session_id)
                    || (is_lead && t.state == "requested")
            })
            .map(|t| t.id)
            .collect();
        let mut items: Vec<Value> = repo::pending_notices(conn.conn(), workspace_id, &owned)
            .unwrap_or_default()
            .iter()
            .map(notice_json)
            .collect();
        // Phase 35 (T-35.2): piggyback pending cross-workspace contract change events once on delivery.
        let cw_events = mcp_studio_storage::contract_watchers::list_pending_events_for_consumer(
            conn.conn(),
            workspace_id,
            20,
        )
        .unwrap_or_default();
        if !cw_events.is_empty() {
            let ack_ids: Vec<String> = cw_events.iter().map(|e| e.id.clone()).collect();
            for ev in &cw_events {
                let target_desc = if ev.target_symbol.is_empty() {
                    ev.target_path.clone()
                } else {
                    format!("{}::{}", ev.target_path, ev.target_symbol)
                };
                items.push(json!({
                    "id": ev.id,
                    "kind": "contract.upstream_changed",
                    "subscription_id": ev.subscription_id,
                    "provider_workspace_id": ev.provider_workspace_id,
                    "watch_kind": ev.watch_kind,
                    "target_path": ev.target_path,
                    "target_symbol": ev.target_symbol,
                    "previous_hash": ev.previous_hash,
                    "new_hash": ev.new_hash,
                    "created_ticket_id": ev.created_ticket_id,
                    "created_at": ev.created_at,
                    "message": format!(
                        "Upstream contract changed in provider workspace '{}' at '{}': {} -> {}",
                        ev.provider_workspace_id, target_desc, ev.previous_hash, ev.new_hash
                    ),
                }));
            }
            if let Err(e) = mcp_studio_storage::contract_watchers::ack_events(
                conn.conn(),
                workspace_id,
                &ack_ids,
            ) {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to ack delivered contract_watcher events",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
            }
        }
        items
    };
    for jn in rt.jobs.take_notices(workspace_id, agent_id) {
        out.push(json!({
            "kind": "job.completed",
            "job_id": jn.job_id,
            "label": jn.label,
            "status": jn.status.as_str(),
            "exit_code": jn.exit_code,
            "elapsed_ms": jn.elapsed_ms,
            "message": jn.summary,
            "finished_at_ms": jn.finished_at_ms,
        }));
    }
    // Server-side audit cadence piggyback notice (F23 / D41).
    let (proj_dir_opt, knowledge_dir, changes_since_audit, deferral) = {
        let conn = mcp_studio_core::lock(&rt.db);
        let pdir = match workspace_project_dir(conn.conn(), workspace_id) {
            Ok(d) => d,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to load workspace project_dir for audit_due notice",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                None
            }
        };
        let kdir = match workspace_knowledge_dir(conn.conn(), workspace_id) {
            Ok(k) => k,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to load workspace knowledge_dir for audit_due notice",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                crate::knowledges::KNOWLEDGES_DIR.to_string()
            }
        };
        (
            pdir,
            kdir,
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), workspace_id)
                .unwrap_or(0),
            mcp_studio_storage::profile::get_workspace_audit_deferral(conn.conn(), workspace_id)
                .unwrap_or_default(),
        )
    };
    if let Some(dir) = proj_dir_opt
        && let Ok(Some(proj)) = crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
        && mcp_studio_core::profile::is_audit_due(
            Some(&proj),
            changes_since_audit,
            deferral.deferred_until_changes,
        )
    {
        out.push(json!({
            "kind": "audit_due",
            "changes_since_audit": changes_since_audit,
            "audit_cadence": proj.audit_cadence.as_str(),
            "audit_skills": proj.audit_skills,
            "message": format!(
                "Audit is due ({changes_since_audit} changes since last audit, cadence={}). Run selected audit skills and call profile.mark_audit_done when complete.",
                proj.audit_cadence.as_str()
            ),
        }));
    }
    out
}

fn notice_json(n: &repo::Notice) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "from_ticket": n.from_ticket,
        "symbol": n.symbol,
        "kind": n.kind,
        "message": n.message,
    })
}

fn fail_dispute(e: mcp_studio_storage::disputes::DisputeError) -> ToolFailure {
    use mcp_studio_storage::disputes::DisputeError;
    match e {
        DisputeError::Validation(msg) => ToolFailure::new("invalid_params", msg),
        DisputeError::NotFound => ToolFailure::new("not_found", "dispute not found"),
        DisputeError::TicketNotFound => {
            ToolFailure::new("ticket_not_found", "subject ticket not found")
        }
        DisputeError::EvidenceRequired(msg) => ToolFailure::new("evidence_required", msg),
        DisputeError::WaveCapExceeded {
            wave_key,
            used,
            cap,
        } => ToolFailure::new(
            "disputes_wave_cap_exceeded",
            format!("disputes_per_wave_cap exceeded for wave '{wave_key}' ({used}/{cap})"),
        ),
        DisputeError::FinalizedIssue {
            existing_dispute_id,
            issue_fingerprint,
        } => ToolFailure::new(
            "dispute_finalized",
            format!(
                "issue '{issue_fingerprint}' is already finalized by dispute '{existing_dispute_id}'"
            ),
        ),
        DisputeError::AlreadyActiveOnTicket {
            existing_dispute_id,
        } => ToolFailure::new(
            "dispute_already_active",
            format!("ticket already has active dispute '{existing_dispute_id}'"),
        ),
        DisputeError::NotVotable(msg) => ToolFailure::new("dispute_not_votable", msg),
        DisputeError::DuplicateVote => ToolFailure::new(
            "duplicate_vote",
            "session has already voted on this dispute",
        ),
        DisputeError::VotingWindowNotClosed { voting_closes_at } => ToolFailure::new(
            "voting_window_not_closed",
            format!("voting window has not closed yet (closes at {voting_closes_at})"),
        ),
        DisputeError::NotLead(msg) => ToolFailure::new("ticket_create_not_delegated", msg),
        DisputeError::InvalidTransition(msg) => ToolFailure::new("invalid_state", msg),
        DisputeError::ReopenRequiresNewEvidence(msg) => {
            ToolFailure::new("reopen_requires_new_evidence", msg)
        }
        DisputeError::Db(db) => ToolFailure::new("db_error", db.to_string()),
    }
}

fn fail(e: TicketError) -> ToolFailure {
    match e {
        TicketError::Frozen(msg) => ToolFailure::new("ERR_CONTRACT_FROZEN", msg),
        TicketError::Duplicate(msg) => ToolFailure::new("duplicate", msg),
        TicketError::EmergencyQuotaExceeded { active, max } => ToolFailure::new(
            "emergency_quota_exceeded",
            format!(
                "emergency quota exceeded: session already has {active}/{max} active emergency tickets"
            ),
        ),
        TicketError::RequestReviewPending { emergency_at } => ToolFailure::new(
            "request_review_pending",
            match emergency_at {
                Some(ts) => format!("ticket is awaiting lead review until {ts}"),
                None => "ticket is awaiting lead review".to_string(),
            },
        ),
        TicketError::CreatorOwnershipLocked(msg) => {
            ToolFailure::new("creator_ownership_locked", msg)
        }
        TicketError::DuplicateActiveBugfix {
            existing_ticket_id,
            state,
        } => ToolFailure::new(
            "duplicate_active_bugfix",
            format!(
                "duplicate active bugfix ticket '{existing_ticket_id}' (state='{state}') already covers the same target"
            ),
        ),
        TicketError::ClaimHoldActive { ticket_id } => ToolFailure::new(
            "claim_on_hold",
            format!(
                "ticket '{ticket_id}' is on hold after claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) to continue"
            ),
        ),
        TicketError::ClaimExtendExhausted => ToolFailure::new(
            "claim_extend_exhausted",
            "claim time extension limit reached: a ticket claim can only be extended once",
        ),
        TicketError::DuplicateNotApplied { reason } => ToolFailure::new(
            "duplicate_not_applied",
            format!("cannot close request as duplicate_resolved: {reason}"),
        ),
        TicketError::CapabilityRejected {
            message,
            rejections,
            window_behavior,
        } => ToolFailure::new("capability_rejected", message).with_data(json!({
            "rejections": rejections,
            "window_behavior": window_behavior,
        })),
        other => ToolFailure::new("ticket_error", other.to_string()),
    }
}

#[allow(clippy::too_many_arguments)] // manifest validator receives workspace policy + AST context directly
pub(crate) fn validate_bugfix_manifest_targets(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
    targets: &[domain::FileTarget],
    ignored_paths: &[String],
    symbol_source_mode: &str,
    lsp_allowed: bool,
    trusted_dir_projects: &[PathBuf],
    tool_label: &str,
) -> Result<(), ToolFailure> {
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    for target in targets {
        if crate::virtual_editor::is_knowledges_path_in(&target.path, &kdir) {
            return Err(ToolFailure::new(
                "scope_denied",
                format!("{tool_label} files cannot include {kdir}/"),
            ));
        }
    }
    let Some(dir) = proj_dir else {
        return Ok(());
    };
    let enforce_trusted = !trusted_dir_projects.is_empty();
    let manifest_paths = domain::scope_paths_from_manifest(targets);
    let mode =
        mcp_studio_ast_engine::SymbolSourceMode::parse(symbol_source_mode).unwrap_or_default();
    use mcp_studio_ast_engine::SymbolSource;

    for target in targets {
        let safe_abs = mcp_studio_core::policy::resolve_safe_path(
            dir,
            &target.path,
            ignored_paths,
            enforce_trusted,
            trusted_dir_projects,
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
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("target file '{}' does not exist on disk", target.path),
                    ));
                }
                if let Some(ref sym) = target.symbol {
                    let src = std::fs::read_to_string(&safe_abs).map_err(|e| {
                        ToolFailure::new(
                            "io_error",
                            format!("failed to read '{}': {e}", target.path),
                        )
                    })?;
                    let resolver = manifest_symbol_resolver(mode, dir, &target.path, lsp_allowed);
                    let found = resolver
                        .find_definition(&src, sym)
                        .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                    if found.is_none() {
                        return Err(ToolFailure::new(
                            "symbol_not_found",
                            format!("symbol '{}' not found in '{}'", sym, target.path),
                        ));
                    }
                } else if target.op == domain::FileOp::Delete {
                    let dangling = crate::virtual_editor::find_dangling_rust_module_refs(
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
    Ok(())
}

pub(crate) fn normalize_ticket_knowledge_refs(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
    raw_refs: &[String],
) -> Result<Vec<String>, ToolFailure> {
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    let prefix = format!("{kdir}/");
    let mut normalized_refs = Vec::with_capacity(raw_refs.len());
    for r in raw_refs {
        if let Some(dir) = proj_dir {
            let (norm, _) = crate::knowledges::validate_ticket_knowledge_ref_in(dir, &kdir, r)
                .map_err(|e| ToolFailure::new("invalid_params", e))?;
            normalized_refs.push(norm);
        } else {
            let rest = r.strip_prefix(&prefix).unwrap_or("");
            if !r.starts_with(&prefix)
                || rest.trim().is_empty()
                || r.contains("..")
                || r.contains('\0')
                || r.contains('\\')
                || r.contains(".knl-data")
            {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("invalid_knowledge_ref: '{r}' must be a relative path under {kdir}/"),
                ));
            }
            normalized_refs.push(r.clone());
        }
    }
    Ok(normalized_refs)
}

fn short_id() -> String {
    let mut b = [0u8; 8];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
