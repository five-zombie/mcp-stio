//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), ticket dispatcher
//! (T-1.5), live plan (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rusqlite::params;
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
        description: "Set or rename a human-friendly alias (e.g. 'Sinta') for the current active agent session (D29).",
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
    /// 3. SQLite `Db::shrink_memory` (preserving >= 2 MiB floor, gated by 15s heavy-reclaim cooldown)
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
            mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .ok()
                .flatten()
                .map(|w| w.project_dir)
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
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
    ) -> mcp_studio_core::policy::PolicyDecision {
        let raw = {
            let db = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::workspaces::get_policy_dsl(db.conn(), workspace_id).unwrap_or_else(
                |_| mcp_studio_storage::workspaces::DEFAULT_POLICY_DSL_JSON.to_string(),
            )
        };
        match mcp_studio_core::policy::parse_policy_dsl(&raw) {
            Ok(ruleset) => ruleset.evaluate(ctx),
            Err(e) => mcp_studio_core::policy::PolicyDecision {
                allowed: false,
                effect: mcp_studio_core::policy::PolicyEffect::Deny,
                matched_rule_id: None,
                reason: format!("stored workspace policy DSL is invalid (fail-closed): {e}"),
            },
        }
    }

    /// Enforce per-workspace resource and rate-budget quotas before queue admission (F18: T-18.2).
    pub fn check_workspace_quota(
        &self,
        workspace_id: &str,
        now_ms: i64,
    ) -> Result<(), mcp_studio_core::policy::QuotaViolation> {
        let bucket = mcp_studio_core::policy::utc_bucket_day(now_ms);
        let (cfg, daily_tokens, index_symbols) = {
            let db = mcp_studio_core::lock(&self.db);
            let cfg = mcp_studio_storage::workspaces::get_quotas(db.conn(), workspace_id)
                .unwrap_or_default();
            let daily = if cfg.max_daily_tokens > 0 {
                mcp_studio_storage::workspaces::daily_tokens_used(db.conn(), workspace_id, &bucket)
                    .unwrap_or(0)
            } else {
                0
            };
            let syms = if cfg.max_index_symbols > 0 {
                mcp_studio_storage::workspaces::workspace_symbol_count(db.conn(), workspace_id)
                    .unwrap_or(0)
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
        res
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
        let cfg =
            mcp_studio_storage::workspaces::get_quotas(db.conn(), workspace_id).unwrap_or_default();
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

    /// Read the active Git branch name from `<project_dir>/.git/HEAD` if available.
    pub fn workspace_git_branch(&self, workspace_id: &str) -> Option<String> {
        let project_dir = {
            let db = mcp_studio_core::lock(&self.db);
            workspace_project_dir(db.conn(), workspace_id)?
        };
        let head = std::fs::read_to_string(project_dir.join(".git/HEAD")).ok()?;
        let trimmed = head.trim();
        if let Some(ref_path) = trimmed.strip_prefix("ref:") {
            let r = ref_path.trim();
            return Some(r.strip_prefix("refs/heads/").unwrap_or(r).to_string());
        }
        if !trimmed.is_empty() {
            return Some(trimmed.chars().take(12).collect());
        }
        None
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
                .ok()
                .flatten()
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

                let ws_kdir = workspace_knowledge_dir(conn, workspace_id);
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

                let ws_info = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten();
                let proj_dir = ws_info
                    .as_ref()
                    .map(|w| w.project_dir.clone())
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
                let ignored_paths: Vec<String> = ws_info
                    .as_ref()
                    .and_then(|w| serde_json::from_str(&w.ignored_paths_json).ok())
                    .unwrap_or_default();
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
                    let lsp_allowed = can_exec_lsp_conn(conn, workspace_id, session_id, now);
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
                                    let resolver =
                                        mcp_studio_ast_engine::CompositeSymbolSource::new(
                                            mode, dir,
                                        )
                                        .with_lsp_allowed(lsp_allowed)
                                        .with_file_path(&target.path);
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
                if let Some(ref dir) = workspace_project_dir(conn, workspace_id) {
                    let ws_kdir = workspace_knowledge_dir(conn, workspace_id);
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

                let req_kdir = workspace_knowledge_dir(conn, workspace_id);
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

                let ws_info = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten();
                let proj_dir = ws_info
                    .as_ref()
                    .map(|w| w.project_dir.clone())
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
                let ignored_paths: Vec<String> = ws_info
                    .as_ref()
                    .and_then(|w| serde_json::from_str(&w.ignored_paths_json).ok())
                    .unwrap_or_default();
                let symbol_source_mode = ws_info
                    .as_ref()
                    .map(|w| w.symbol_source.clone())
                    .unwrap_or_else(|| "auto".to_string());

                let normalized_refs =
                    normalize_ticket_knowledge_refs(proj_dir.as_deref(), &req_kdir, &raw_refs)?;

                validate_bugfix_manifest_targets(
                    proj_dir.as_deref(),
                    &req_kdir,
                    &targets,
                    &ignored_paths,
                    &symbol_source_mode,
                    can_exec_lsp_conn(conn, workspace_id, session_id, now),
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
                let ws_info = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten();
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
                        let ignored_paths: Vec<String> = ws_info
                            .as_ref()
                            .and_then(|w| serde_json::from_str(&w.ignored_paths_json).ok())
                            .unwrap_or_default();
                        let symbol_source_mode = ws_info
                            .as_ref()
                            .map(|w| w.symbol_source.clone())
                            .unwrap_or_else(|| "auto".to_string());
                        validate_bugfix_manifest_targets(
                            proj_dir.as_deref(),
                            &approve_kdir,
                            &targets,
                            &ignored_paths,
                            &symbol_source_mode,
                            can_exec_lsp_conn(conn, workspace_id, session_id, now),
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
                let is_lead = match session_id {
                    Some(sid) if !sid.trim().is_empty() => {
                        mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                            conn,
                            workspace_id,
                            sid,
                            now,
                        )
                        .unwrap_or(false)
                    }
                    _ => false,
                };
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
                let cwd = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten()
                    .map(|w| w.project_dir)
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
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

    #[allow(clippy::too_many_arguments)]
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

pub(crate) fn can_exec_lsp_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> bool {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_lsp_exec_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .unwrap_or(false)
        }
        _ => false,
    }
}

impl ToolRuntime {
    pub fn can_exec_lsp(&self, workspace_id: &str, session_id: Option<&str>, now: i64) -> bool {
        match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_exec_lsp_conn(conn.conn(), workspace_id, Some(sid), now)
            }
            _ => false,
        }
    }

    pub fn require_lsp_exec_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        if !self.can_exec_lsp(workspace_id, session_id, now) {
            return Err(ToolFailure::new(
                "lsp_not_delegated",
                "session does not have lsp_exec delegation (required for LSP execution); grant it from the workspace Connected Sessions panel in the dashboard",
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
            Some(sid) => {
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                    conn.conn(),
                    workspace_id,
                    sid,
                    now,
                )
                .unwrap_or(false)
            }
            None => false,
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
            session_id.is_some_and(|sid| {
                mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                    conn.conn(),
                    workspace_id,
                    sid,
                    now,
                )
                .unwrap_or(false)
            })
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
            let dir = workspace_project_dir(conn.conn(), workspace_id);
            let kdir = workspace_knowledge_dir(conn.conn(), workspace_id);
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

fn workspace_project_dir(conn: &rusqlite::Connection, workspace_id: &str) -> Option<PathBuf> {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .ok()
        .flatten()
        .map(|w| w.project_dir)
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
}

fn workspace_knowledge_dir(conn: &rusqlite::Connection, workspace_id: &str) -> String {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .ok()
        .flatten()
        .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
        .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string())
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
        .ok();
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
        Value::String(s) => serde_json::from_str::<Vec<String>>(s)
            .unwrap_or_default()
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
        let is_lead = match session_id {
            Some(sid) => mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                conn.conn(),
                workspace_id,
                sid,
                now,
            )
            .unwrap_or(false),
            None => false,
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
        (
            workspace_project_dir(conn.conn(), workspace_id),
            workspace_knowledge_dir(conn.conn(), workspace_id),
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
                    let resolver = mcp_studio_ast_engine::CompositeSymbolSource::new(mode, dir)
                        .with_lsp_allowed(lsp_allowed)
                        .with_file_path(&target.path);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SRC_V1: &str = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
    const SRC_INTERNAL_REFACTOR: &str = "pub fn add(x: i32, y: i32) -> i32 { x + y + 1 }";
    const SRC_SIGNATURE: &str = "pub fn add(a: i64, b: i64) -> i64 { a + b }";

    fn runtime() -> Arc<ToolRuntime> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-tools-{}-{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000)
            .unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let rt = ToolRuntime::new(db, 30_000);
        rt.start_queue();
        rt
    }

    async fn call(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> Value {
        call_agent(
            rt,
            "agent-1",
            &json!({ "name": tool, "arguments": arguments }),
        )
        .await
        .expect("tool call")
    }

    async fn call_err(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> ToolFailure {
        call_agent(
            rt,
            "agent-1",
            &json!({ "name": tool, "arguments": arguments }),
        )
        .await
        .expect_err("tool call must fail")
    }

    fn seed_test_project_profile(dir: &std::path::Path) {
        crate::knowledges::write_project_profile(dir, &Default::default(), now_ms()).unwrap();
    }

    fn delegate_test_ticket_session(rt: &Arc<ToolRuntime>, workspace_id: &str) -> String {
        let sid = mcp_studio_storage::mcp_sessions::new_uuid();
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn.conn(),
            workspace_id,
            &sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some("agent-1"),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            workspace_id,
            &sid,
            true,
            "user",
            Some("operator"),
            now,
        )
        .unwrap()
        .unwrap();
        sid
    }

    async fn new_ticket(rt: &Arc<ToolRuntime>) -> String {
        let sid = delegate_test_ticket_session(rt, DEFAULT_WORKSPACE);
        let created = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "T",
                        "scope": ["src/lib.rs"],
                        "knowledge_refs": [".knowledges/docs/plan.md"]
                    }
                }),
            )
            .await
            .expect("ticket.create");
        created["ticket_id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn semantic_gate_preserves_version_on_internal_refactor() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;

        let r1 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_V1 }),
        )
        .await;
        assert_eq!(r1["version_bumped"], json!(true));
        assert_eq!(r1["contract_version"], json!(1));

        // Internal refactor (parameters renamed, body changed) → no bump.
        let r2 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_INTERNAL_REFACTOR }),
        )
        .await;
        assert_eq!(r2["version_bumped"], json!(false));
        assert_eq!(r2["contract_version"], json!(1));

        // Change the public signature → bump.
        let r3 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_SIGNATURE }),
        )
        .await;
        assert_eq!(r3["version_bumped"], json!(true));
        assert_eq!(r3["contract_version"], json!(2));
    }

    #[tokio::test]
    async fn explicit_path_always_bumps_version() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;
        let _ = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "source": SRC_V1 }),
        )
        .await;

        let r = call(
            &rt,
            "ticket.propose_contract_change",
            json!({ "ticket_id": tid, "symbol": "add", "source": SRC_INTERNAL_REFACTOR }),
        )
        .await;
        assert_eq!(r["version_bumped"], json!(true));
        assert_eq!(r["contract_version"], json!(2));
    }

    #[tokio::test]
    async fn contract_source_symbol_not_found_explicit_error() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;
        let err = call_err(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "missing", "source": SRC_V1 }),
        )
        .await;
        assert_eq!(err.code, "symbol_not_found");
    }

    #[tokio::test]
    async fn isolate_two_workspaces_ticket_idempotency_and_metrics() {
        let rt = runtime();
        let base = std::env::temp_dir().join(format!(
            "mcp-studio-iso-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir_a = base.join("ws-alpha");
        let dir_b = base.join("ws-beta");
        std::fs::create_dir_all(dir_a.join(".knowledges")).unwrap();
        std::fs::create_dir_all(dir_b.join(".knowledges")).unwrap();
        std::fs::write(dir_a.join(".knowledges/plan.md"), "# Alpha\n").unwrap();
        std::fs::write(dir_b.join(".knowledges/plan.md"), "# Beta\n").unwrap();

        let (ws_a, ws_b) = {
            let db = mcp_studio_core::lock(&rt.db);
            let spec =
                |slug: &str, pdir: &std::path::Path| mcp_studio_storage::workspaces::NewWorkspace {
                    slug: slug.into(),
                    title: slug.into(),
                    description: String::new(),
                    project_dir: pdir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: format!("mcp-{slug}"),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                };
            let a =
                mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-alpha", &dir_a), 100)
                    .unwrap();
            let b =
                mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-beta", &dir_b), 101)
                    .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &a.id,
                true,
                100,
            )
            .unwrap();
            seed_test_project_profile(&dir_a);
            seed_test_project_profile(&dir_b);
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            (a.id, b.id)
        };

        let sid_a = delegate_test_ticket_session(&rt, &ws_a);
        let sid_b = delegate_test_ticket_session(&rt, &ws_b);

        // Create a ticket in ws_a with idempotency_key "k1"
        let created_a = rt
            .call_in_workspace_with_session(
                &ws_a,
                "agent-1",
                Some(&sid_a),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Alpha Task",
                        "idempotency_key": "k1",
                        "knowledge_refs": [".knowledges/plan.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid_a = created_a["ticket_id"].as_str().unwrap().to_string();

        // The same idempotency key ("k1") in ws_b does NOT collide / does not replay ws_a
        let created_b = rt
            .call_in_workspace_with_session(
                &ws_b,
                "agent-1",
                Some(&sid_b),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Beta Task",
                        "idempotency_key": "k1",
                        "knowledge_refs": [".knowledges/plan.md"]
                    }
                }),
            )
            .await
            .unwrap();
        assert!(created_b.get("replay").is_none());
        let tid_b = created_b["ticket_id"].as_str().unwrap().to_string();
        assert_ne!(tid_a, tid_b);

        // ticket.list in ws_a only sees ws_a tickets, not ws_b
        let list_a = rt
            .call_in_workspace(
                &ws_a,
                "agent-1",
                &json!({ "name": "ticket.list", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(list_a.as_array().unwrap().len(), 1);
        assert_eq!(list_a[0]["id"], json!(tid_a));

        // An agent in ws_b cannot claim a ticket owned by ws_a
        let claim_cross = rt
            .call_in_workspace(
                &ws_b,
                "agent-2",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_a } }),
            )
            .await;
        assert!(claim_cross.is_err());

        // Metrics isolated per workspace
        let ma = rt.metrics_for(&ws_a);
        let mb = rt.metrics_for(&ws_b);
        assert_eq!(ma.tools_total, 2);
        assert_eq!(ma.tools_succeeded, 2);
        assert_eq!(mb.tools_total, 2);
        assert_eq!(mb.tools_succeeded, 1);
        assert_eq!(mb.tools_failed, 1);
    }

    #[tokio::test]
    async fn tool_policy_rejects_before_queue_per_workspace() {
        let rt = runtime();
        rt.set_tool_policy(
            DEFAULT_WORKSPACE,
            ToolPolicy::with_allowlist(["ticket.list"]),
        );

        let err = rt
            .call(
                "agent-1",
                &json!({ "name": "ticket.create", "arguments": { "title": "Rejected" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "tool_denied");

        let m = rt.metrics_for(DEFAULT_WORKSPACE);
        assert_eq!(m.policy_denied, 1);
        assert_eq!(m.tools_failed, 1);

        // Tools in the allowlist still run
        let ok = rt
            .call(
                "agent-1",
                &json!({ "name": "ticket.list", "arguments": {} }),
            )
            .await;
        assert!(ok.is_ok());
    }

    #[tokio::test]
    async fn a9_background_job_start_wait_heartbeat_cancel_isolation_and_piggyback_notice() {
        let rt = runtime();

        // 0. Forbidden shells & disk-mutating binaries (sh, rm, git) are ALWAYS blocked (D28 / T-9.6).
        for forbidden in ["sh", "/bin/sh", "rm", "git"] {
            let denied = rt
                .call(
                    "agent-bg",
                    &json!({
                        "name": "job.start",
                        "arguments": { "program": forbidden, "args": [] }
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(denied.code, "policy_denied");
        }

        // Allow only `echo` and `sleep` for this workspace; unlisted or path-spoofed binaries stay denied.
        rt.set_job_command_policy(
            DEFAULT_WORKSPACE,
            mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo", "sleep", "sh"]),
        );
        let spoofed = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": { "program": "/bin/echo", "args": ["blocked"] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(spoofed.code, "policy_denied");

        // Even when listed in the allowlist, `sh` stays blocked.
        let still_blocked = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": { "program": "sh", "args": ["-c", "echo blocked"] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(still_blocked.code, "policy_denied");

        // 1. Start a fast job → returns job_id + poll_after_ms immediately
        let started = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": {
                        "program": "echo",
                        "args": ["done-a9"],
                        "label": "check-a9",
                        "timeout_ms": 10000
                    }
                }),
            )
            .await
            .unwrap();
        let jid = started["job_id"].as_str().unwrap().to_string();
        assert_eq!(started["status"], "running");
        assert!(started["poll_after_ms"].as_i64().unwrap() > 0);

        // 2. job.wait wakes when it finishes and includes the output_tail
        let waited = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": jid, "max_wait_ms": 5000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(waited["status"], "succeeded");
        assert_eq!(waited["heartbeat"], false);
        assert_eq!(waited["exit_code"], 0);
        assert!(waited["output_tail"].as_str().unwrap().contains("done-a9"));

        // 2b. job.log returns paginated chunks with cursor metadata
        let log_p1 = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.log",
                    "arguments": { "job_id": jid, "offset": 0, "limit": 4 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(log_p1["offset"], 0);
        assert_eq!(log_p1["chunk"], "done");
        assert_eq!(log_p1["has_more"], true);
        let log_p2 = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.log",
                    "arguments": { "job_id": jid, "offset": log_p1["next_offset"], "limit": 64 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(log_p2["has_more"], false);
        assert_eq!(log_p2["eof"], true);
        assert!(log_p2["chunk"].as_str().unwrap().contains("-a9"));

        // 3. The piggyback completion notice appears in pending_notices_for_workspace (single delivery)
        let notices = pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg");
        assert!(
            notices
                .iter()
                .any(|n| n["kind"] == "job.completed" && n["job_id"] == jid)
        );
        assert!(pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg").is_empty());

        // 4. Workspace isolation: another workspace cannot read a job_id owned by DEFAULT_WORKSPACE
        let cross = rt
            .call_in_workspace(
                "ws-other",
                "agent-bg",
                &json!({ "name": "job.status", "arguments": { "job_id": jid } }),
            )
            .await;
        assert!(cross.is_err());

        // 5. Slow job → a short job.wait returns heartbeat=true → then job.cancel
        let slow = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": {
                        "program": "sleep",
                        "args": ["5"],
                        "label": "slow-verify"
                    }
                }),
            )
            .await
            .unwrap();
        let slow_id = slow["job_id"].as_str().unwrap().to_string();

        let hb = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": slow_id, "max_wait_ms": 80 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(hb["status"], "running");
        assert_eq!(hb["heartbeat"], true);

        rt.call(
            "agent-bg",
            &json!({ "name": "job.cancel", "arguments": { "job_id": slow_id } }),
        )
        .await
        .unwrap();
        let done_cancel = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": slow_id, "max_wait_ms": 3000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(done_cancel["status"], "cancelled");

        // 6. job.list shows both jobs in this workspace
        let listed = rt
            .call("agent-bg", &json!({ "name": "job.list", "arguments": {} }))
            .await
            .unwrap();
        assert_eq!(listed["jobs"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn f9_knowledges_virtual_editor_locks_pending_merge_and_delete_sync() {
        let rt = runtime();
        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f9-tools-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/docs/spec.md"), "# Spec\n").unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
        )
        .unwrap();

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f9-ws".into(),
                    title: "F9 WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f9".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        seed_test_project_profile(&proj);

        // 1. knowledge.write MUST be rejected without an explicitly delegated session
        let denied_wr = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "knowledge.write",
                    "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied_wr.code, "knowledge_write_not_delegated");

        let kw_sid = "11111111-2222-3333-4444-555555555555";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                kw_sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
        }
        // Session exists but is not yet delegated -> still rejected
        let denied_sess = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "knowledge.write",
                    "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied_sess.code, "knowledge_write_not_delegated");

        // Grant knowledge.write delegation to the session -> succeeds
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                kw_sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let wr = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "knowledge.write",
                    "arguments": { "path": "docs/notes.md", "content": "# Notes\n" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(wr["path"], ".knowledges/docs/notes.md");
        let rd = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "knowledge.read",
                    "arguments": { "path": ".knowledges/docs/notes.md" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(rd["content"], "# Notes\n");
        let ls = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "knowledge.list", "arguments": {} }),
            )
            .await
            .unwrap();
        assert!(
            ls["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == ".knowledges/docs/spec.md")
        );

        // 2. ticket.create requires explicit session delegation, then validates knowledge_refs
        let unauth_ticket = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": { "title": "Not delegated yet", "knowledge_refs": [".knowledges/docs/spec.md"] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(unauth_ticket.code, "ticket_create_not_delegated");

        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                kw_sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }

        let bad_no_refs = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({ "name": "ticket.create", "arguments": { "title": "No refs" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_no_refs.code, "invalid_params");

        let bad_trav = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Traversal",
                        "knowledge_refs": [".knowledges/../src/lib.rs"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_trav.code, "invalid_params");

        // 3. Create two tickets (T1 ready, T2 will expire to pending) + T3 depending on T2
        let t1 = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Edit alpha",
                        "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "alpha" }],
                        "knowledge_refs": [".knowledges/docs/spec.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        let t2 = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-2",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Edit beta",
                        "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "beta" }],
                        "knowledge_refs": [".knowledges/docs/spec.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        let t3 = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-3",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Depends on beta",
                        "scope": ["src/lib.rs"],
                        "knowledge_refs": [".knowledges/docs/spec.md"],
                        "depends_on": [t2]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t1 } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t2 } }),
        )
        .await
        .unwrap();

        // 4. buffer.open rejects expires_in_ms > MAX_VIRTUAL_SESSION_TTL_MS and scope: []
        let bad_ttl = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": t1,
                        "path": "src/lib.rs",
                        "symbol": "alpha",
                        "expires_in_ms": domain::MAX_VIRTUAL_SESSION_TTL_MS + 1
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_ttl.code, "invalid_params");

        let bad_scope = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": t1,
                        "path": "src/other.rs",
                        "expires_in_ms": 60_000
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_scope.code, "scope_denied");

        // 5. Open buffers on distinct symbols -> out-of-manifest symbol is rejected
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t1,
                    "path": "src/lib.rs",
                    "symbol": "alpha",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();

        let lock_conflict = rt
            .call_in_workspace(
                &ws_id,
                "agent-2",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": t2,
                        "path": "src/lib.rs",
                        "symbol": "alpha",
                        "expires_in_ms": 60_000
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(lock_conflict.code, "scope_denied");

        rt.call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t2,
                    "path": "src/lib.rs",
                    "symbol": "beta",
                    "expires_in_ms": 60_000
                }
            }),
        )
        .await
        .unwrap();

        // 6. AST symbol.replace + buffer.preview on T1
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "symbol.replace",
                "arguments": {
                    "ticket_id": t1,
                    "path": "src/lib.rs",
                    "symbol": "alpha",
                    "content": "pub fn alpha() -> i32 { 42 }"
                }
            }),
        )
        .await
        .unwrap();
        let prev = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.preview",
                    "arguments": { "ticket_id": t1, "path": "src/lib.rs" }
                }),
            )
            .await
            .unwrap();
        assert!(prev["content"].as_str().unwrap().contains("42"));

        // 7. Expire T2 via claim_hold_at + claim_expires_at in the past + janitor tick -> T2 pending (expired),
        //    T3 cascaded to pending (reference pending), T2 buffer frozen.
        {
            let db = mcp_studio_core::lock(&rt.db);
            db.conn()
                .execute(
                    "UPDATE tickets SET claim_hold_at = 1, claim_expires_at = 2 WHERE workspace_id = ?1 AND id = ?2",
                    params![&ws_id, &t2],
                )
                .unwrap();
        }
        rt.run_janitor_tick(now_ms()).unwrap();
        {
            let db = mcp_studio_core::lock(&rt.db);
            let t2_row = repo::get_ticket(db.conn(), &ws_id, &t2).unwrap().unwrap();
            let t3_row = repo::get_ticket(db.conn(), &ws_id, &t3).unwrap().unwrap();
            assert_eq!(t2_row.state, "pending");
            assert_eq!(t2_row.pending_reason, "expired");
            assert_eq!(t3_row.state, "pending");
            assert_eq!(t3_row.pending_reason, "reference pending");
        }

        // 8. virtual.merge commits ready T1 and excludes pending T2/T3 in `excluded_pending`
        let merged = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "virtual.merge", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(merged["merged"].as_array().unwrap().len(), 1);
        assert_eq!(merged["merged"][0]["ticket_id"], t1);
        let excl = merged["excluded_pending"].as_array().unwrap();
        assert!(
            excl.iter()
                .any(|x| x["ticket_id"] == t2 && x["reason"] == "expired")
        );
        assert!(
            excl.iter()
                .any(|x| x["ticket_id"] == t3 && x["reason"] == "reference pending")
        );

        let on_disk = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
        assert!(on_disk.contains("pub fn alpha() -> i32 { 42 }"));

        // 9. ticket.delete requires reason, writes `## Ticket Log` + `ticket-history.md`, and audits
        let no_reason = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({ "name": "ticket.delete", "arguments": { "ticket_id": t1, "reason": "   " } }),
            )
            .await
            .unwrap_err();
        assert_eq!(no_reason.code, "delete_reason_required");

        let del = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.delete",
                    "arguments": { "ticket_id": t1, "reason": "merged alpha to trunk" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(del["deleted"], true);
        let spec_after = std::fs::read_to_string(proj.join(".knowledges/docs/spec.md")).unwrap();
        assert!(spec_after.contains("## Ticket Log"));
        assert!(spec_after.contains("AI (agent:agent-1)"));
        assert!(spec_after.contains("merged alpha to trunk"));
        let hist_after =
            std::fs::read_to_string(proj.join(".knowledges/ticket-history.md")).unwrap();
        assert!(hist_after.contains(&t1));

        // 10. Create a brand-new nested file via buffer.open -> buffer.patch -> buffer.commit
        let t_new = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(kw_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Create new module file",
                        "ticket_type": "feature",
                        "files": [{ "op": "create", "path": "src/new_mod/created.rs" }],
                        "knowledge_refs": [".knowledges/docs/spec.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_new } }),
        )
        .await
        .unwrap();
        let opened_new = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": t_new,
                        "path": "src/new_mod/created.rs",
                        "expires_in_ms": 60_000
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(opened_new["created"], true);
        assert!(!proj.join("src/new_mod/created.rs").exists());

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_new,
                    "path": "src/new_mod/created.rs",
                    "start": 0,
                    "end": 0,
                    "replacement": "pub fn created_hello() -> &'static str { \"ok\" }\n"
                }
            }),
        )
        .await
        .unwrap();
        let prev_new = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.preview",
                    "arguments": { "ticket_id": t_new, "path": "src/new_mod/created.rs" }
                }),
            )
            .await
            .unwrap();
        assert!(
            prev_new["content"]
                .as_str()
                .unwrap()
                .contains("created_hello")
        );

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t_new } }),
        )
        .await
        .unwrap();
        let new_on_disk = std::fs::read_to_string(proj.join("src/new_mod/created.rs")).unwrap();
        assert!(new_on_disk.contains("pub fn created_hello()"));

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn f10_symbol_queries_cow_branching_batch_budgets_line_ending_and_delta_metrics() {
        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f10-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/docs/plan.md"), "# Plan\n").unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn compute(x: i32) -> i32 { x + 1 }
pub fn caller() -> i32 { compute(5) }
",
        )
        .unwrap();

        let (rt, ws_id) = {
            let db_path = proj.join("studio.db");
            let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
            mcp_studio_storage::db::migrate(&db, &db_path, &proj.join("bak"), 1).unwrap();
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f10-ws".into(),
                    title: "F10 Workspace".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "f10-mcp".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap();
            let rt = ToolRuntime::new(db, 60_000);
            rt.set_journal_root(proj.join("buffers"));
            rt.set_line_ending(mcp_studio_core::editor::commit::LineEnding::Crlf);
            rt.start_queue();
            (rt, ws.id)
        };

        // 1. T-10.1: symbol.list, symbol.find, symbol.references
        let listed = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.list", "arguments": { "path": "src/lib.rs" } }),
            )
            .await
            .unwrap();
        assert_eq!(listed["total"], 2);
        assert_eq!(listed["truncated"], false);

        let found = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.find", "arguments": { "path": "src/lib.rs", "name": "compute" } }),
            )
            .await
            .unwrap();
        assert_eq!(found["found"], true);
        assert_eq!(found["symbol"]["kind"], "function");

        let refs = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.references", "arguments": { "path": "src/lib.rs", "name": "compute" } }),
            )
            .await
            .unwrap();
        assert_eq!(refs["total"], 1);

        // T-10.4: symbol_info_budget enforces upstream truncation
        rt.set_output_budgets(256, 32_768);
        let capped = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.list", "arguments": { "path": "src/lib.rs" } }),
            )
            .await
            .unwrap();
        assert_eq!(capped["truncated"], true);
        assert_eq!(capped["omitted_count"], 1);
        rt.set_output_budgets(8_192, 32_768);

        seed_test_project_profile(&proj);

        // 2. T-10.2 & T-10.3: Create + claim ticket, open buffer, CoW branch experiment (drop + promote) via batch.exec
        let f10_sid = delegate_test_ticket_session(&rt, &ws_id);
        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f10_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "F10 CoW & batch",
                        "scope": ["src/lib.rs"],
                        "knowledge_refs": [".knowledges/docs/plan.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        let batch = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "ticket_id": tid,
                        "return_only_final": true,
                        "steps": [
                            { "name": "ticket.claim", "arguments": {} },
                            { "name": "buffer.open", "arguments": { "path": "src/lib.rs", "expires_in_ms": 60000 } },
                            { "name": "buffer.branch", "arguments": { "branch": "exp-bad" } },
                            { "name": "symbol.replace", "arguments": { "path": "src/lib.rs", "branch": "exp-bad", "symbol": "compute", "content": "pub fn compute(x: i32) -> i32 { -999 }" } },
                            { "name": "buffer.branch_drop", "arguments": { "branch": "exp-bad" } },
                            { "name": "buffer.branch", "arguments": { "branch": "exp-good" } },
                            { "name": "symbol.replace", "arguments": { "path": "src/lib.rs", "branch": "exp-good", "symbol": "compute", "content": "pub fn compute(x: i32) -> i32 { x * 10 }" } },
                            { "name": "buffer.branch_promote", "arguments": { "branch": "exp-good" } },
                            { "name": "buffer.preview", "arguments": { "path": "src/lib.rs" } }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(batch["ok"], true);
        assert_eq!(batch["steps_executed"], 9);
        assert!(
            batch.get("results").is_none(),
            "return_only_final omits intermediate results"
        );
        let preview_txt = batch["result"]["content"].as_str().unwrap();
        assert!(preview_txt.contains("x * 10"));
        assert!(!preview_txt.contains("-999"));

        // 3. T-10.4 & T-10.5: Commit normalizes CRLF and records delta efficiency metrics
        let committed = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid } }),
            )
            .await
            .unwrap();
        assert_eq!(committed["committed"], true);

        let disk_bytes = std::fs::read(proj.join("src/lib.rs")).unwrap();
        assert!(
            disk_bytes.windows(2).any(|w| w == b"\r\n"),
            "LineEnding::Crlf must normalize line endings on disk"
        );

        let metrics = rt.metrics_for(&ws_id);
        assert_eq!(metrics.patch_ops, 2);
        assert!(metrics.total_patch_bytes > 0);
        assert!(metrics.total_target_file_bytes >= metrics.total_patch_bytes);

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn f11_intent_manifest_eager_locking_multifile_and_atomic_delete() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f11-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src/legacy")).unwrap();
        std::fs::write(proj.join(".knowledges/docs/arch.md"), "# Arch\n").unwrap();
        std::fs::write(
            proj.join("src/router.rs"),
            "pub fn register_routes() -> usize { 1 }\npub fn health() -> bool { true }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/legacy/old_auth.rs"),
            "pub fn legacy_check() -> bool { false }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub mod router;\npub mod legacy { pub mod old_auth; }\n",
        )
        .unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f11-ws".into(),
                    title: "F11 Manifest WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f11".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        seed_test_project_profile(&proj);
        let f11_sid = delegate_test_ticket_session(&rt, &ws_id);

        // 1. Validation rejections on ticket.create:
        // (a) op: "create" on existing file rejected
        let err_exists = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Duplicate file",
                        "ticket_type": "feature",
                        "files": [{ "op": "create", "path": "src/router.rs" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_exists.code, "invalid_params");

        // (b) op: "update" with non-existent AST symbol rejected
        let err_sym = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Missing symbol",
                        "files": [{ "op": "update", "path": "src/router.rs", "symbol": "does_not_exist" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_sym.code, "symbol_not_found");

        // (c) op: "delete" on Rust module still referenced in src/lib.rs without updating src/lib.rs rejected
        let err_ref = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Dangling delete",
                        "ticket_type": "cleanup",
                        "files": [{ "op": "delete", "path": "src/legacy/old_auth.rs" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_ref.code, "invalid_params");
        assert!(err_ref.message.contains("src/lib.rs"));

        // 2. Valid multi-op manifest ticket: create + symbol-scoped update + whole-file delete + update lib.rs
        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Migrate auth to JWT",
                        "ticket_type": "feature",
                        "files": [
                            { "op": "create", "path": "src/auth/jwt.rs" },
                            { "op": "update", "path": "src/router.rs", "symbol": "register_routes" },
                            { "op": "delete", "path": "src/legacy/old_auth.rs" },
                            { "op": "update", "path": "src/lib.rs" }
                        ],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid_main = created["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(created["ticket_type"], "feature");

        // Conflicting ticket on same symbol `register_routes` vs parallel ticket on `health`
        let tid_conflict = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-2",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Conflict register_routes",
                        "files": [{ "op": "update", "path": "src/router.rs", "symbol": "register_routes" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        let tid_parallel = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-2",
                Some(&f11_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Update health endpoint",
                        "ticket_type": "bugfix",
                        "files": [{ "op": "update", "path": "src/router.rs", "symbol": "health" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. Eager locking on claim: tid_main locks all manifest entries atomically
        let claimed_main = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_main } }),
            )
            .await
            .unwrap();
        assert_eq!(claimed_main["state"], "claimed");

        // tid_conflict fails fast at ticket.claim before opening any buffer
        let err_claim_conflict = rt
            .call_in_workspace(
                &ws_id,
                "agent-2",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_conflict } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_claim_conflict.code, "lock_conflict");

        // tid_parallel (symbol `health` on same `src/router.rs`) succeeds in parallel!
        let claimed_parallel = rt
            .call_in_workspace(
                &ws_id,
                "agent-2",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_parallel } }),
            )
            .await
            .unwrap();
        assert_eq!(claimed_parallel["state"], "claimed");

        // 4. Multi-file virtual session on tid_main: open 4 files in one ticket
        let open_jwt = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/auth/jwt.rs",
                        "expires_in_ms": 120_000
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(open_jwt["op"], "create");
        assert_eq!(open_jwt["created"], true);

        let open_router = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/router.rs",
                        "expires_in_ms": 120_000
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(open_router["op"], "update");

        let open_del = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.open",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/legacy/old_auth.rs",
                        "expires_in_ms": 120_000
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(open_del["op"], "delete");
        assert_eq!(open_del["staged_delete"], true);

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/lib.rs",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();

        // Symbol-scoped manifest rejects buffer.patch outside owned symbol (e.g. `health`) AND symbol.replace on non-owned symbol `health`
        let err_whole_patch = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/router.rs",
                        "target": "pub fn health() -> bool { true }",
                        "replacement": "pub fn health() -> bool { false }"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_whole_patch.code, "buffer_error");

        let err_other_sym = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "symbol.replace",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/router.rs",
                        "symbol": "health",
                        "content": "pub fn health() -> bool { false }"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_other_sym.code, "scope_denied");

        // Staged delete file rejects patching
        let err_patch_del = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid_main,
                        "path": "src/legacy/old_auth.rs",
                        "start": 0,
                        "end": 1,
                        "replacement": "x"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_patch_del.code, "buffer_error");

        // Apply valid multi-file edits across jwt.rs, router.rs, and lib.rs
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/auth/jwt.rs",
                    "start": 0,
                    "end": 0,
                    "replacement": "pub fn verify_jwt() -> bool { true }\n"
                }
            }),
        )
        .await
        .unwrap();

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "symbol.replace",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/router.rs",
                    "symbol": "register_routes",
                    "content": "pub fn register_routes() -> usize { 2 }"
                }
            }),
        )
        .await
        .unwrap();

        let lib_len = std::fs::read_to_string(proj.join("src/lib.rs"))
            .unwrap()
            .len();
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid_main,
                    "path": "src/lib.rs",
                    "start": 0,
                    "end": lib_len,
                    "replacement": "pub mod auth { pub mod jwt; }\npub mod router;\n"
                }
            }),
        )
        .await
        .unwrap();

        // 5. Commit tid_main: creates src/auth/jwt.rs, updates src/router.rs & src/lib.rs, and atomically deletes src/legacy/old_auth.rs
        let commit_res = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid_main } }),
            )
            .await
            .unwrap();
        assert_eq!(commit_res["committed"], true);
        let committed_files = commit_res["committed_files"].as_array().unwrap();
        assert_eq!(committed_files.len(), 4);
        assert!(proj.join("src/auth/jwt.rs").exists());
        assert!(!proj.join("src/legacy/old_auth.rs").exists());
        let router_after = std::fs::read_to_string(proj.join("src/router.rs")).unwrap();
        assert!(router_after.contains("register_routes() -> usize { 2 }"));
        assert!(router_after.contains("pub fn health() -> bool { true }"));

        // 6. Parallel ticket tid_parallel can now edit `health` cleanly and commit on top of updated router.rs
        rt.call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": tid_parallel,
                    "path": "src/router.rs",
                    "expires_in_ms": 120_000
                }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({
                "name": "symbol.replace",
                "arguments": {
                    "ticket_id": tid_parallel,
                    "path": "src/router.rs",
                    "symbol": "health",
                    "content": "pub fn health() -> bool { false }"
                }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace(
            &ws_id,
            "agent-2",
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid_parallel } }),
        )
        .await
        .unwrap();
        let router_final = std::fs::read_to_string(proj.join("src/router.rs")).unwrap();
        assert!(router_final.contains("register_routes() -> usize { 2 }"));
        assert!(router_final.contains("pub fn health() -> bool { false }"));

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn f12_guided_workflow_scaffold_plan_validate_promote_and_autocomplete() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f12-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&proj).unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f12-ws".into(),
                    title: "F12 Workflow WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f12".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        // 1a. Fresh project without profiles -> workflow.status reports `profile_onboarding` (D41).
        let st_prof = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st_prof["current_stage"], "profile_onboarding");
        assert_eq!(
            st_prof["next_recommended_action"]["tool"],
            "profile.set_user"
        );

        // Complete Layer 1 (Global User Profile) & Layer 2 (Tier 0 project-profile.md).
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "profile.set_user",
                "arguments": { "role": "solo_dev", "autonomy_level": "execute_first" }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "profile.set_project",
                "arguments": {
                    "project_type": "backend_service",
                    "phase": "dev",
                    "stack_familiarity": "intermediate",
                    "principles": ["KISS", "YAGNI", "SRP"],
                    "user_confirmed": true,
                    "confidence_score": 90
                }
            }),
        )
        .await
        .unwrap();

        // 1b. Profiles ready, Tier 1 docs missing -> workflow.status transitions to `bootstrap_knowledge`.
        let st0 = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st0["current_stage"], "bootstrap_knowledge");
        assert_eq!(st0["next_recommended_action"]["tool"], "knowledge.scaffold");
        assert_eq!(st0["knowledge"]["project_profile_ready"], true);
        assert_eq!(st0["knowledge"]["tier1_ready"], false);

        // 2. knowledge.scaffold requires active session delegation (`knowledge_write_delegated`).
        let sess_id = "22222222-3333-4444-5555-666666666666";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                sess_id,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now_ms(),
            )
            .unwrap();
        }
        let err_unauth = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "knowledge.scaffold",
                    "arguments": { "preset": "full", "project_name": "Demo App" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_unauth.code, "knowledge_write_not_delegated");

        // Delegate knowledge.write to session and scaffold full + feature docs idempotently.
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                sess_id,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap();
        }
        let scaf_full = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "knowledge.scaffold",
                    "arguments": { "preset": "full", "project_name": "Demo App" }
                }),
            )
            .await
            .unwrap();
        assert!(
            scaf_full["created"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == ".knowledges/docs/architecture.md")
        );
        assert!(
            scaf_full["created"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == ".knowledges/roadmap.md")
        );
        let scaf_feat = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "knowledge.scaffold",
                    "arguments": { "preset": "feature", "feature_slug": "jwt-auth" }
                }),
            )
            .await
            .unwrap();
        assert!(
            scaf_feat["created"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == ".knowledges/features/jwt-auth_prd.md")
        );
        assert!(
            scaf_feat["created"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == ".knowledges/features/jwt-auth_plan.md")
        );
        let map_text = std::fs::read_to_string(proj.join(".knowledges/map.json")).unwrap();
        assert!(map_text.contains("jwt-auth_prd.md"));
        assert!(map_text.contains("jwt-auth_plan.md"));

        // Seed existing source file for the subsequent multi-ticket plan validation.
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("src/router.rs"),
            "pub fn register_routes() -> usize { 1 }\n",
        )
        .unwrap();

        // 3. After scaffolding Tier 1-3 -> workflow.status transitions to `planning`.
        let st1 = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st1["current_stage"], "planning");
        assert_eq!(st1["knowledge"]["tier1_ready"], true);
        assert_eq!(st1["next_recommended_action"]["tool"], "plan.create");

        // 4. plan.create requires explicit ticket lifecycle delegation on the session.
        let err_plan_unauth = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "plan.create",
                    "arguments": { "title": "Unauthorized Plan" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_plan_unauth.code, "ticket_create_not_delegated");

        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                sess_id,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }

        // Create a multi-ticket sprint Plan where T2 depends on file created by T1.
        let created_plan = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({
                    "name": "plan.create",
                    "arguments": {
                        "title": "Sprint 1 - Auth",
                        "goal": "Implement JWT auth module and mount routes",
                        "kind": "sprint",
                        "knowledge_refs": [".knowledges/features/jwt-auth_prd.md"],
                        "milestones": [
                            { "id": "M1", "title": "Core Auth", "exit_criteria": ["JWT helper & router tests pass"] }
                        ],
                        "draft_tickets": [
                            {
                                "ref_key": "T2",
                                "milestone": "M1",
                                "title": "Update router and newly created jwt file",
                                "ticket_type": "feature",
                                "files": [
                                    { "op": "update", "path": "src/router.rs", "symbol": "register_routes" },
                                    { "op": "update", "path": "src/jwt.rs" }
                                ],
                                "depends_on_keys": ["T1"]
                            },
                            {
                                "ref_key": "T1",
                                "milestone": "M1",
                                "title": "Create jwt module",
                                "ticket_type": "feature",
                                "files": [
                                    { "op": "create", "path": "src/jwt.rs" }
                                ]
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        let plan_id = created_plan["plan_id"].as_str().unwrap().to_string();
        assert_eq!(created_plan["status"], "draft");

        // 5. plan.validate runs readiness gate & topological order (`T1` before `T2`).
        let validated = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "plan.validate", "arguments": { "plan_id": plan_id } }),
            )
            .await
            .unwrap();
        assert_eq!(validated["valid"], true);
        assert_eq!(validated["status"], "ready");
        assert_eq!(validated["execution_order"], json!(["T1", "T2"]));

        // 6. Enable require_plan_approval -> plan.promote blocked until approved.
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::update(
                conn.conn(),
                &ws_id,
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    require_plan_approval: Some(true),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
        }
        let err_unapproved = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({ "name": "plan.promote", "arguments": { "plan_id": plan_id } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_unapproved.code, "plan_approval_required");

        // Approve plan -> plan.promote atomically creates T1 and T2 with dependency edge.
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::plans::approve_plan(
                conn.conn(),
                &ws_id,
                &plan_id,
                "operator",
                now_ms(),
            )
            .unwrap();
        }
        let promoted = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sess_id),
                &json!({ "name": "plan.promote", "arguments": { "plan_id": plan_id } }),
            )
            .await
            .unwrap();
        assert_eq!(promoted["status"], "promoted");
        assert_eq!(promoted["tickets_created"], 2);
        let t1_id = promoted["tickets"][0]["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        let t2_id = promoted["tickets"][1]["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 7. workflow.status now reports `execution` with T1 in `ready_to_claim` and T2 in `blocked`.
        let st2 = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st2["current_stage"], "execution");
        assert_eq!(st2["next_recommended_action"]["tool"], "ticket.claim");
        assert_eq!(
            st2["tickets"]["ready_to_claim"].as_array().unwrap().len(),
            1
        );
        assert_eq!(st2["tickets"]["blocked"].as_array().unwrap().len(), 1);

        // 8. Complete T1 and T2 -> Plan auto-completes and workflow.status reaches `review_and_sync`.
        for tid in [&t1_id, &t2_id] {
            rt.call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
            )
            .await
            .unwrap();
            for st in ["in_progress", "review", "done"] {
                rt.call_in_workspace(
                    &ws_id,
                    "agent-1",
                    &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": st } }),
                )
                .await
                .unwrap();
            }
        }
        let read_done = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "plan.read", "arguments": { "plan_id": plan_id } }),
            )
            .await
            .unwrap();
        assert_eq!(read_done["status"], "completed");
        assert_eq!(read_done["progress"]["done"], 2);

        let st3 = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st3["current_stage"], "review_and_sync");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn f13_git_and_gh_scopes_guardrails_and_workflow() {
        assert_eq!(crate::auth::required_scope("git.status"), "git:read");
        assert_eq!(crate::auth::required_scope("git.commit"), "git:write");
        assert_eq!(crate::auth::required_scope("gh.actions_list"), "gh:read");
        assert_eq!(crate::auth::required_scope("gh.actions_rerun"), "gh:write");

        let rt = runtime();
        rt.start_queue();

        let repo_dir = std::env::temp_dir().join(format!(
            "mcp-studio-f13-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

        let init_ok = std::process::Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .status
            .success();
        assert!(init_ok, "git init must succeed in temp test repo");
        let _ = std::process::Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(&repo_dir)
            .output();
        let _ = std::process::Command::new("git")
            .args(["config", "user.name", "Test Agent"])
            .current_dir(&repo_dir)
            .output();
        let _ = std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&repo_dir)
            .output();
        let _ = std::process::Command::new("git")
            .args(["commit", "-m", "initial commit"])
            .current_dir(&repo_dir)
            .output();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f13-ws".into(),
                    title: "F13 Git WS".into(),
                    description: String::new(),
                    project_dir: repo_dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f13".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: r#"[".env","secrets/"]"#.into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        // Raw `git` in job.start remains blocked.
        let job_git_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "job.start",
                    "arguments": { "program": "git", "args": ["status"] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(job_git_err.code, "policy_denied");

        // Create feature branch via git.branch_create.
        let br = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "git.branch_create",
                    "arguments": { "name": "feat/d33-git-scope" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(br["created"], true);
        assert_eq!(br["branch"], "feat/d33-git-scope");

        // Empty commit rejected before staging.
        let empty_commit_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "git.commit",
                    "arguments": { "message": "empty should fail" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(empty_commit_err.code, "nothing_staged");

        // Path traversal, `.git` internals, and workspace `ignored_paths` rejected on git.add.
        for bad_path in ["../outside.txt", ".git/config", ".env", "secrets/key.pem"] {
            let deny_err = rt
                .call_in_workspace(
                    &ws_id,
                    "agent-1",
                    &json!({
                        "name": "git.add",
                        "arguments": { "paths": [bad_path] }
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(
                deny_err.code, "scope_denied",
                "expected scope_denied for {bad_path}"
            );
        }

        // Modify file -> git.status -> git.add -> git.commit -> git.log.
        std::fs::write(repo_dir.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        let st = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "git.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(st["branch"], "feat/d33-git-scope");
        assert_eq!(st["clean"], false);

        rt.call_in_workspace(
            &ws_id,
            "agent-1",
            &json!({
                "name": "git.add",
                "arguments": { "paths": ["src/lib.rs"] }
            }),
        )
        .await
        .unwrap();

        let cmt = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "git.commit",
                    "arguments": { "message": "bump version to 2" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(cmt["committed"], true);
        assert!(cmt["commit_hash"].as_str().unwrap().len() >= 7);

        let log = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "git.log", "arguments": { "limit": 2 } }),
            )
            .await
            .unwrap();
        assert_eq!(log["commits"][0]["subject"], "bump version to 2");

        // Force push is rejected by safety policy.
        let force_push_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "git.push",
                    "arguments": { "branch": "feat/d33-git-scope", "force": true }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(force_push_err.code, "destructive_op_rejected");

        // Invalid repo format on gh.* is rejected cleanly.
        let bad_repo_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "gh.actions_list",
                    "arguments": { "repo": "not-a-valid-slug" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_repo_err.code, "invalid_params");

        std::fs::remove_dir_all(&repo_dir).ok();
    }

    #[tokio::test]
    async fn workflow_status_reports_session_role_wait_vs_code_and_rules() {
        let rt = runtime();
        let worker_sid = "99999999-1111-4222-8333-444444444444";
        let planner_sid = "88888888-1111-4222-8333-444444444444";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            for (sid, agent) in [(worker_sid, "worker-1"), (planner_sid, "planner-1")] {
                mcp_studio_storage::mcp_sessions::upsert_session(
                    conn.conn(),
                    DEFAULT_WORKSPACE,
                    sid,
                    mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                    Some(agent),
                    "2025-06-18",
                    mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                    now,
                )
                .unwrap();
            }
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                DEFAULT_WORKSPACE,
                planner_sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }

        // 1. Worker session with no open tickets -> instructed to WAIT
        let w_wait = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "worker-1",
                Some(worker_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(w_wait["session_role"]["role"], "worker");
        assert_eq!(w_wait["session_role"]["can_manage_tickets"], false);
        assert_eq!(w_wait["next_recommended_action"]["mode"], "wait");
        assert_eq!(w_wait["coding_lifecycle"]["coding_allowed_now"], false);
        assert!(w_wait["ticket_creation_rules"]["required_fields"].is_array());

        // 2. Planner session -> role lead_planner, creates a ticket
        let p_plan = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "planner-1",
                Some(planner_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(p_plan["session_role"]["role"], "lead_planner");
        assert_eq!(p_plan["session_role"]["can_manage_tickets"], true);

        let created = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "planner-1",
                Some(planner_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Worker task",
                        "scope": ["src/lib.rs"],
                        "knowledge_refs": [".knowledges/docs/plan.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        // 3. Worker sees ready_to_claim -> instructed to CLAIM, then after claim instructed to CODE
        let w_claim = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "worker-1",
                Some(worker_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(w_claim["next_recommended_action"]["mode"], "claim");
        assert_eq!(w_claim["next_recommended_action"]["tool"], "ticket.claim");

        rt.call_in_workspace_with_session(
            DEFAULT_WORKSPACE,
            "worker-1",
            Some(worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();

        let w_code = rt
            .call_in_workspace_with_session(
                DEFAULT_WORKSPACE,
                "worker-1",
                Some(worker_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(w_code["next_recommended_action"]["mode"], "code");
        assert_eq!(w_code["coding_lifecycle"]["coding_allowed_now"], true);
        assert_eq!(w_code["session_role"]["my_active_tickets"][0]["id"], tid);
    }

    #[tokio::test]
    async fn f15_t2_incremental_cross_file_index_and_rename_preview() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f15-t2-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join("scripts")).unwrap();
        std::fs::write(
            proj.join(".knowledges/docs/arch.md"),
            "# Arch
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/pricing.ts"),
            "export function computeDiscount(price: number): number {
    return price * 0.1;
}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/checkout.ts"),
            "import { computeDiscount } from './pricing';
export function finalPrice(p: number): number {
    return p - computeDiscount(p);
}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("scripts/player.gd"),
            "class_name Player
func heal(amount: int) -> int:
	return amount
",
        )
        .unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f15-t2-ws".into(),
                    title: "F15 T2 Symbol Index WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f15-t2".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        // 1. Workspace-wide symbol.find without `path` discovers symbols across TS and GDScript
        let find_ts = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.find", "arguments": { "name": "computeDiscount" } }),
            )
            .await
            .unwrap();
        assert_eq!(find_ts["found"], true);
        assert_eq!(find_ts["scope"], "workspace");
        assert_eq!(find_ts["definitions"][0]["path"], "src/pricing.ts");
        assert_eq!(find_ts["definitions"][0]["language"], "typescript");

        let find_gd = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.find", "arguments": { "name": "heal" } }),
            )
            .await
            .unwrap();
        assert_eq!(find_gd["found"], true);
        assert_eq!(find_gd["definitions"][0]["path"], "scripts/player.gd");
        assert_eq!(find_gd["definitions"][0]["language"], "gdscript");

        // 2. Workspace-wide symbol.references traces cross-file references in src/checkout.ts
        let refs_res = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.references", "arguments": { "name": "computeDiscount" } }),
            )
            .await
            .unwrap();
        assert_eq!(refs_res["scope"], "workspace");
        assert_eq!(refs_res["total"], 2);
        assert_eq!(
            refs_res["affected_files"],
            json!(["src/checkout.ts", "src/pricing.ts"])
        );

        seed_test_project_profile(&proj);

        // 3. Ticket covering only `src/pricing.ts` -> `symbol.rename(preview=true)` detects `src/checkout.ts` as out_of_manifest_files
        let sid = "15151515-1111-4222-8333-444444444444";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }

        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Update pricing discount",
                        "files": [{ "op": "update", "path": "src/pricing.ts" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        let preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "symbol.rename",
                    "arguments": {
                        "ticket_id": tid,
                        "old_name": "computeDiscount",
                        "new_name": "calcDiscount",
                        "preview": true
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(preview["preview"], true);
        assert_eq!(preview["in_manifest_files"], json!(["src/pricing.ts"]));
        assert_eq!(preview["out_of_manifest_files"], json!(["src/checkout.ts"]));
        assert_eq!(preview["safe_single_file"], false);
        assert_eq!(
            preview["suggested_manifest_targets"],
            json!([{ "op": "update", "path": "src/checkout.ts" }])
        );

        // 4. Multi-language AST edit (`symbol.insert` on TypeScript) + `buffer.commit` updates SQLite index incrementally
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": tid, "path": "src/pricing.ts", "expires_in_ms": 60_000 }
            }),
        )
        .await
        .unwrap();

        let live_rename = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "symbol.rename",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/pricing.ts",
                        "old_name": "computeDiscount",
                        "new_name": "calcDiscount"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            live_rename["cross_file_warnings"]["out_of_manifest_files"],
            json!(["src/checkout.ts"])
        );

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": tid, "path": "src/pricing.ts", "expires_in_ms": 60_000 }
            }),
        )
        .await
        .unwrap();

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "symbol.insert",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/pricing.ts",
                    "symbol": "calcDiscount",
                    "position": "after",
                    "text": "
export function computeTax(amount: number): number {
    return amount * 0.05;
}
"
                }
            }),
        )
        .await
        .unwrap();

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();

        // Newly inserted `computeTax` is immediately queryable via workspace-wide `symbol.find`
        let find_new = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.find", "arguments": { "name": "computeTax" } }),
            )
            .await
            .unwrap();
        assert_eq!(find_new["found"], true);
        assert_eq!(find_new["definitions"][0]["path"], "src/pricing.ts");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn f15_t3_t4_t5_lsp_fallback_structured_diagnostics_and_batch_piping() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-f15-gate-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join("scripts")).unwrap();
        std::fs::write(
            proj.join(".knowledges/docs/arch.md"),
            "# Arch
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/pricing.ts"),
            "export function computeDiscount(price: number): number {
    return price * 0.1;
}

export function computeTax(price: number): number {
    return price * 0.05;
}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/checkout.ts"),
            "export function finalPrice(p: number): number {
    return p;
}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("scripts/player.gd"),
            "class_name Player
func move_unit(delta: float) -> void:
	pass
",
        )
        .unwrap();

        // 1. T-15.3: Workspace configured with `symbol_source = "lsp"` is accepted and falls back cleanly
        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f15-gate-ws".into(),
                    title: "F15 Gate G15 WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-f15-gate".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "lsp".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        // Phase 27 (D44): Strict `symbol_source = "lsp"` rejects undelegated sessions with `lsp_not_delegated`
        let undelegated_lsp_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(undelegated_lsp_err.code, "lsp_not_delegated");

        // Once a session is explicitly delegated for LSP execution, strict `symbol_source = "lsp"`
        // reaches the LSP sidecar layer and returns `ast_error` when no GDScript LSP binary is installed
        let lsp_sid = "15151515-aaaa-4333-8444-555555555555";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                lsp_sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
                conn.conn(),
                &ws_id,
                lsp_sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap();
        }
        let strict_lsp_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(lsp_sid),
                &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(strict_lsp_err.code, "ast_error");
        assert!(
            strict_lsp_err
                .message
                .contains("no LSP server binary available")
        );

        // Switching to `symbol_source = "auto"` falls back cleanly to built-in `tree-sitter`
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::update(
                conn.conn(),
                &ws_id,
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    symbol_source: Some("auto".into()),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
        }
        let gd_syms = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({ "name": "symbol.list", "arguments": { "path": "scripts/player.gd" } }),
            )
            .await
            .unwrap();
        assert_eq!(gd_syms["symbols"][0]["name"], "Player");
        assert_eq!(gd_syms["symbols"][1]["name"], "move_unit");

        seed_test_project_profile(&proj);

        // 2. T-15.4: `ticket.check` parses structured diagnostics and maps `(file, line, symbol)`
        let sid = "15151515-2222-4333-8444-555555555555";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("agent-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }

        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Fix pricing return type",
                        "files": [{ "op": "update", "path": "src/pricing.ts" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();

        let tsc_sample =
            "src/pricing.ts(2,5): error TS2322: Type 'string' is not assignable to type 'number'.
                          src/checkout.ts(2,5): warning TS6133: Unused variable.
";
        let check_all = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.check",
                    "arguments": { "raw_output": tsc_sample }
                }),
            )
            .await
            .unwrap();
        assert_eq!(check_all["diagnostic_summary"]["checker"], "tsc");
        assert_eq!(check_all["diagnostic_summary"]["total"], 2);
        assert_eq!(check_all["diagnostic_summary"]["errors"], 1);
        assert_eq!(check_all["diagnostic_summary"]["warnings"], 1);
        assert_eq!(check_all["diagnostics"][0]["symbol"], "computeDiscount");
        assert_eq!(check_all["diagnostics"][0]["symbol_kind"], "function");
        assert_eq!(check_all["diagnostics"][1]["symbol"], "finalPrice");

        let check_scoped = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.check",
                    "arguments": { "raw_output": tsc_sample, "scope_to_ticket": true }
                }),
            )
            .await
            .unwrap();
        assert_eq!(check_scoped["diagnostic_summary"]["total"], 1);
        assert_eq!(check_scoped["diagnostics"][0]["file"], "src/pricing.ts");

        // 3. T-15.5: `batch.exec` output piping (`$step.<id>.<field_path>`, `$prev`) + `filter` + `project`
        let batch = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "return_only_final": true,
                        "project": ["found", "path", "symbol.name", "symbol.start_line"],
                        "steps": [
                            {
                                "id": "list_pricing",
                                "name": "symbol.list",
                                "arguments": { "path": "src/pricing.ts" },
                                "filter": {
                                    "field": "symbols",
                                    "where": { "name": "computeTax" }
                                },
                                "project": ["symbols[].name", "symbols[].start_line"]
                            },
                            {
                                "id": "find_tax",
                                "name": "symbol.find",
                                "arguments": {
                                    "name": "$step.list_pricing.symbols[0].name"
                                }
                            },
                            {
                                "name": "symbol.find",
                                "arguments": {
                                    "name": "$step.list_pricing.symbols[0].name",
                                    "path": "$prev.definitions[0].path"
                                }
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(batch["ok"], true);
        assert_eq!(batch["steps_executed"], 3);
        assert_eq!(batch["result"]["found"], true);
        assert_eq!(batch["result"]["path"], "src/pricing.ts");
        assert_eq!(batch["result"]["symbol"]["name"], "computeTax");
        assert_eq!(batch["result"]["symbol"]["start_line"], 5);
        assert!(batch["result"].get("symbol_info_budget").is_none());

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn aud15_aud16_batch_exec_advanced_filter_aggregate_for_each_and_when() {
        let rt = runtime();
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-batch-ext-{}-{}",
            std::process::id(),
            short_id()
        ));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/a.rs"),
            "pub fn alpha_one() -> i32 { 1 }
fn internal_helper() -> i32 { 2 }
pub struct OrderItem { pub id: u64 }
pub fn shared_fn() -> i32 { 0 }
",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/b.rs"),
            "pub fn alpha_two() -> i32 { 3 }
pub fn beta_calc() -> i32 { 4 }
pub fn shared_fn() -> i32 { 5 }
",
        )
        .unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("batch-ext-{}", short_id()),
                    title: "Batch Ext WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-batch-ext".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap();
            ws.id
        };

        // 1. Advanced filter operators (regex, ne, gt, in) + group_by / distinct / sort_by / pluck
        let filter_and_agg = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "return_only_final": false,
                        "steps": [
                            {
                                "id": "all_syms",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "aggregate": { "field": "symbols", "op": "group_by", "by": "kind" }
                            },
                            {
                                "id": "filtered_fns",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "filter": {
                                    "field": "symbols",
                                    "where": {
                                        "kind": { "in": ["function", "fn"] },
                                        "name": { "regex": "^alpha_", "ne": "internal_helper" },
                                        "start_line": { "gte": 1, "lt": 10 }
                                    }
                                },
                                "aggregate": { "field": "symbols", "op": "pluck", "by": "name" }
                            },
                            {
                                "id": "sorted_desc",
                                "name": "symbol.list",
                                "arguments": { "path": "src/b.rs" },
                                "aggregate": { "field": "symbols", "op": "sort_by", "by": "start_line", "order": "desc" }
                            },
                            {
                                "id": "distinct_kinds",
                                "name": "symbol.list",
                                "arguments": { "path": "src/a.rs" },
                                "aggregate": { "field": "symbols", "op": "distinct", "by": "kind" }
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(filter_and_agg["ok"], true);
        let step_results = filter_and_agg["results"].as_array().unwrap();
        assert_eq!(step_results[0]["result"]["total_items"], 4);
        assert_eq!(step_results[1]["result"], json!(["alpha_one"]));
        let sorted_syms = step_results[2]["result"]["symbols"].as_array().unwrap();
        assert_eq!(sorted_syms[0]["name"], "shared_fn");
        assert_eq!(sorted_syms[1]["name"], "beta_calc");
        assert_eq!(sorted_syms[2]["name"], "alpha_two");
        assert_eq!(step_results[3]["result"]["count"], 2);

        // 2. for_each fan-out + count aggregation + `when` conditional execution & skip
        let fanout_and_when = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "return_only_final": false,
                        "steps": [
                            {
                                "id": "find_alpha",
                                "name": "symbol.find",
                                "arguments": { "name": "shared_fn" },
                                "aggregate": { "field": "definitions", "op": "distinct", "by": "path" }
                            },
                            {
                                "id": "scan_matched_files",
                                "name": "symbol.list",
                                "when": { "ref": "$step.find_alpha.count", "gt": 0 },
                                "for_each": "$step.find_alpha.values",
                                "as": "file_path",
                                "arguments": { "path": "$file_path" },
                                "project": ["path", "symbols[].name"],
                                "aggregate": { "op": "count" }
                            },
                            {
                                "id": "should_skip",
                                "name": "symbol.list",
                                "when": { "ref": "$step.find_alpha.count", "eq": 0 },
                                "arguments": { "path": "src/a.rs" }
                            },
                            {
                                "id": "after_skip",
                                "name": "workflow.status",
                                "when": {
                                    "all": [
                                        { "ref": "$step.should_skip.skipped", "eq": true },
                                        { "ref": "$step.scan_matched_files.count", "eq": 2 }
                                    ]
                                }
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(fanout_and_when["ok"], true);
        let f_steps = fanout_and_when["results"].as_array().unwrap();
        assert_eq!(f_steps[0]["result"]["count"], 2);
        assert_eq!(f_steps[1]["fanout_count"], 2);
        assert_eq!(f_steps[1]["result"]["count"], 2);
        assert_eq!(f_steps[2]["skipped"], true);
        assert_eq!(f_steps[2]["result"]["skipped"], true);
        assert_eq!(f_steps[3]["ok"], true);
        assert!(f_steps[3].get("skipped").is_none());

        // 3. Enforce MAX_BATCH_FANOUT (64)
        let too_many: Vec<Value> = (0..65).map(|i| json!(format!("f_{i}.rs"))).collect();
        let fanout_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
                &json!({
                    "name": "batch.exec",
                    "arguments": {
                        "steps": [
                            {
                                "name": "symbol.list",
                                "for_each": too_many,
                                "arguments": { "path": "$item" }
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(fanout_err.code, "invalid_params");
        assert!(fanout_err.message.contains("maximum fan-out"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud16_symbol_transform_preview_cow_buffer_and_atomic_commit() {
        let rt = runtime();
        rt.start_queue();
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-sym-transform-{}-{}",
            std::process::id(),
            short_id()
        ));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
        std::fs::write(
            dir.join(".knowledges/docs/spec.md"),
            "# Spec
",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/api.rs"),
            "pub fn api_ping() -> i32 { 1 }
fn internal_only() -> i32 { 2 }
pub fn api_pong() -> i32 { 3 }
",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/extra.rs"),
            "pub fn api_status() -> i32 { 200 }
",
        )
        .unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("sym-xform-{}", short_id()),
                    title: "Sym Transform WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-sym-xform".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        seed_test_project_profile(&dir);
        let sid = delegate_test_ticket_session(&rt, &ws_id);
        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Add #[inline] to public api_* functions in api.rs",
                        "knowledge_refs": [".knowledges/docs/spec.md"],
                        "files": [{ "op": "update", "path": "src/api.rs" }]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        let query = "(function_item (visibility_modifier) name: (identifier) @name) @target";

        // 1. Workspace-wide preview=true finds matches in both src/api.rs (in_manifest) and src/extra.rs (out_of_manifest)
        let preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "symbol.transform",
                    "arguments": {
                        "preview": true,
                        "ticket_id": tid,
                        "language": "rust",
                        "query": query,
                        "replacement": "#[inline]\n@target",
                        "where": { "name": { "regex": "^api_" } }
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(preview["preview"], true);
        assert_eq!(preview["total_matches"], 3);
        assert_eq!(preview["in_manifest_files"], json!(["src/api.rs"]));
        assert_eq!(preview["out_of_manifest_files"], json!(["src/extra.rs"]));
        assert_eq!(preview["files"][0]["preflight_ok"], true);

        // 2. Claim ticket -> open CoW buffer -> apply symbol.transform -> preview & commit atomically
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": "in_progress" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/api.rs", "expires_in_ms": 120_000 } }),
        )
        .await
        .unwrap();

        let applied = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "symbol.transform",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/api.rs",
                        "query": query,
                        "replacement": "#[inline]\n@target",
                        "where": { "name": { "regex": "^api_" } }
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(applied["preview"], false);
        assert_eq!(applied["match_count"], 2);

        let committed = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid } }),
            )
            .await
            .unwrap();
        assert_eq!(committed["committed"], true);

        let on_disk = std::fs::read_to_string(dir.join("src/api.rs")).unwrap();
        assert!(on_disk.contains("#[inline]\npub fn api_ping()"));
        assert!(on_disk.contains("#[inline]\npub fn api_pong()"));
        assert!(!on_disk.contains("#[inline]\nfn internal_only()"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f20_t1_durable_queue_checkpoint_and_controlled_boot_replay() {
        let rt = runtime();
        let ws = "ws-dev-0001";

        // 1. Live tool call writes a durable checkpoint and finishes as `completed`
        let live_res = rt
            .call_in_workspace(
                ws,
                "agent-live",
                &json!({
                    "name": "workflow.status",
                    "arguments": {}
                }),
            )
            .await
            .unwrap();
        assert!(live_res.is_object());
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let recent = mcp_studio_storage::queue::list_recent(conn.conn(), ws, 10).unwrap();
            assert_eq!(recent.len(), 1);
            assert_eq!(recent[0].tool_name, "workflow.status");
            assert!(recent[0].is_idempotent);
            assert_eq!(recent[0].state, "completed");
            assert_eq!(recent[0].attempt_count, 1);
        }

        // 2. Simulate crash leaving 3 unfinished jobs in SQLite:
        //    - idempotent `workflow.status` (attempt 1 of 3) -> should replay & complete
        //    - non-idempotent `ticket.create` -> MUST be abandoned_on_restart (never replayed)
        //    - exhausted idempotent `ticket.list` (attempt 2 of 2) -> marked failed
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            for (id, tool) in [
                ("c_crash_idem", "workflow.status"),
                ("c_crash_mut", "ticket.create"),
                ("c_crash_exh", "ticket.list"),
            ] {
                let row = repo::ToolCall {
                    id: id.into(),
                    workspace_id: ws.into(),
                    ticket_id: None,
                    agent_id: Some("agent-crash".into()),
                    tool_name: tool.into(),
                    state: "running".into(),
                    idempotency_key: None,
                    deadline_at: Some(now + 60_000),
                    created_at: now,
                    started_at: Some(now),
                    finished_at: None,
                    error_code: None,
                };
                repo::insert_tool_call(conn.conn(), &row).unwrap();
            }

            mcp_studio_storage::queue::enqueue_checkpoint(
                conn.conn(),
                &mcp_studio_storage::queue::NewDurableJob {
                    id: "c_crash_idem",
                    workspace_id: ws,
                    idempotency_key: Some("idem-replay-1"),
                    tool_name: "workflow.status",
                    agent_id: "agent-crash",
                    session_id: None,
                    ticket_id: None,
                    is_idempotent: true,
                    payload_json: "{}",
                    max_attempts: 3,
                    now,
                },
            )
            .unwrap();
            mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_idem", now + 1).unwrap();

            mcp_studio_storage::queue::enqueue_checkpoint(
                conn.conn(),
                &mcp_studio_storage::queue::NewDurableJob {
                    id: "c_crash_mut",
                    workspace_id: ws,
                    idempotency_key: Some("mut-no-replay-1"),
                    tool_name: "ticket.create",
                    agent_id: "agent-crash",
                    session_id: None,
                    ticket_id: None,
                    is_idempotent: false,
                    payload_json: r#"{"title":"Must Not Replay"}"#,
                    max_attempts: 3,
                    now: now + 2,
                },
            )
            .unwrap();
            mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_mut", now + 3).unwrap();

            mcp_studio_storage::queue::enqueue_checkpoint(
                conn.conn(),
                &mcp_studio_storage::queue::NewDurableJob {
                    id: "c_crash_exh",
                    workspace_id: ws,
                    idempotency_key: None,
                    tool_name: "ticket.list",
                    agent_id: "agent-crash",
                    session_id: None,
                    ticket_id: None,
                    is_idempotent: true,
                    payload_json: "{}",
                    max_attempts: 2,
                    now: now + 4,
                },
            )
            .unwrap();
            mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_exh", now + 5).unwrap();
            mcp_studio_storage::queue::mark_running(conn.conn(), "c_crash_exh", now + 6).unwrap();
        }

        // 3. Run boot recovery with IdempotentOnly
        let summary = rt
            .recover_durable_queue_on_boot(mcp_studio_core::queue::ReplayPolicy::IdempotentOnly)
            .unwrap();
        assert_eq!(summary.requeued, 1);
        assert_eq!(summary.abandoned, 1);
        assert_eq!(summary.exhausted, 1);

        // Wait briefly for the replayed idempotent job to finish on the worker pool
        for _ in 0..50 {
            let done = {
                let conn = mcp_studio_core::lock(&rt.db);
                mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_idem")
                    .unwrap()
                    .map(|j| j.state == "completed")
                    .unwrap_or(false)
            };
            if done {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        {
            let conn = mcp_studio_core::lock(&rt.db);
            let idem = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_idem")
                .unwrap()
                .unwrap();
            assert_eq!(idem.state, "completed");
            assert_eq!(idem.attempt_count, 2);

            let mut_job = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_mut")
                .unwrap()
                .unwrap();
            assert_eq!(mut_job.state, "abandoned_on_restart");
            assert_eq!(mut_job.attempt_count, 1);

            let exh = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_exh")
                .unwrap()
                .unwrap();
            assert_eq!(exh.state, "failed");

            // Zero duplicate tickets created from the abandoned mutation
            assert!(
                repo::list_tickets(conn.conn(), ws, None)
                    .unwrap()
                    .is_empty()
            );
        }

        // 4. Verify ReplayPolicy::None abandons even an idempotent queued job
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::queue::enqueue_checkpoint(
                conn.conn(),
                &mcp_studio_storage::queue::NewDurableJob {
                    id: "c_crash_none_policy",
                    workspace_id: ws,
                    idempotency_key: None,
                    tool_name: "workflow.status",
                    agent_id: "agent-crash",
                    session_id: None,
                    ticket_id: None,
                    is_idempotent: true,
                    payload_json: "{}",
                    max_attempts: 3,
                    now: now_ms(),
                },
            )
            .unwrap();
        }
        let summary_none = rt
            .recover_durable_queue_on_boot(mcp_studio_core::queue::ReplayPolicy::None)
            .unwrap();
        assert_eq!(summary_none.requeued, 0);
        assert_eq!(summary_none.abandoned, 1);
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let j = mcp_studio_storage::queue::get_job(conn.conn(), "c_crash_none_policy")
                .unwrap()
                .unwrap();
            assert_eq!(j.state, "abandoned_on_restart");
        }
    }

    #[tokio::test]
    async fn skeleton_preview_self_healing_patch_and_provenance_revert() {
        let rt = runtime();
        let dir = std::env::temp_dir().join(format!("mcp-e2e-prov-{}", short_id()));
        std::fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".knowledges/docs/spec.md"), "# Spec\n").unwrap();
        let orig_code =
            "pub fn compute(x: i32) -> i32 {\n    let doubled = x * 2;\n    doubled + 1\n}\n";
        std::fs::write(dir.join("src/math.rs"), orig_code).unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("prov-e2e-{}", short_id()),
                    title: "Provenance E2E".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-prov-e2e".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        seed_test_project_profile(&dir);
        let sid = delegate_test_ticket_session(&rt, &ws_id);
        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Update compute formula",
                        "knowledge_refs": [".knowledges/docs/spec.md"],
                        "files": [{ "op": "update", "path": "src/math.rs" }]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.update", "arguments": { "ticket_id": tid, "state": "in_progress" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "src/math.rs", "expires_in_ms": 120_000 } }),
        )
        .await
        .unwrap();

        // 1. Skeleton preview prunes function body
        let skel = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.preview",
                    "arguments": { "ticket_id": tid, "path": "src/math.rs", "mode": "skeleton" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(skel["mode"], "skeleton");
        assert!(
            skel["content"]
                .as_str()
                .unwrap()
                .contains("pub fn compute(x: i32) -> i32 { /* ... */ }")
        );

        // 2. Stale snippet emits self-healing nearest_match hint
        let miss = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/math.rs",
                        "target": "pub fn compute(x: i32) -> i32 {\n    let doubled = x * 3;\n    doubled + 1\n}",
                        "replacement": "pub fn compute(x: i32) -> i32 {\n    x * 10\n}"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert!(miss.message.contains("nearest_match"));
        assert!(miss.message.contains("x * 2"));

        // 3. Exact snippet patch succeeds and returns compact unified diff
        let patched = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/math.rs",
                        "target": "    let doubled = x * 2;\n    doubled + 1",
                        "replacement": "    x * 10"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(patched["lines_added"], 1);
        assert_eq!(patched["lines_removed"], 2);
        assert!(
            patched["unified_diff"]
                .as_str()
                .unwrap()
                .contains("+    x * 10")
        );

        // 4. Commit records SQLite provenance entry
        let committed = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": tid } }),
            )
            .await
            .unwrap();
        assert_eq!(committed["committed"], true);
        let prov_id = committed["committed_files"][0]["provenance_id"]
            .as_i64()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("src/math.rs")).unwrap(),
            "pub fn compute(x: i32) -> i32 {\n    x * 10\n}\n"
        );

        // 5. Selective revert restores original file content on disk
        let reverted = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.provenance",
                    "arguments": { "action": "revert", "edit_id": prov_id }
                }),
            )
            .await
            .unwrap();
        assert_eq!(reverted["reverted"], true);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/math.rs")).unwrap(),
            orig_code
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud18_greenfield_skip_and_brownfield_workflow_gates() {
        let rt = runtime();
        rt.start_queue();

        let base = std::env::temp_dir().join(format!(
            "mcp-studio-aud18-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let green_dir = base.join("greenfield");
        let brown_dir = base.join("brownfield");
        std::fs::create_dir_all(&green_dir).unwrap();
        std::fs::create_dir_all(brown_dir.join("src")).unwrap();
        std::fs::write(brown_dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        std::fs::write(brown_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

        let (green_ws, brown_ws) = {
            let conn = mcp_studio_core::lock(&rt.db);
            let g = mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "aud18-green".into(),
                    title: "AUD18 Greenfield".into(),
                    description: String::new(),
                    project_dir: green_dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "aud18-green".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap()
            .id;
            let b = mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "aud18-brown".into(),
                    title: "AUD18 Brownfield".into(),
                    description: String::new(),
                    project_dir: brown_dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "aud18-brown".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                101,
            )
            .unwrap()
            .id;
            (g, b)
        };

        // 1. Greenfield workspace requires profiling until completed or skipped.
        let wf_green_0 = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_green_0["current_stage"], "profile_onboarding");
        assert_eq!(wf_green_0["active_profile"]["project_mode"], "greenfield");
        assert_eq!(wf_green_0["active_profile"]["profiling_required"], true);
        assert_eq!(wf_green_0["active_profile"]["profiling_skipped"], false);

        // 1b. Hard gate blocks knowledge.scaffold & plan.create before profiling or confirmed skip.
        let blocked_scaf = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "knowledge.scaffold", "arguments": { "preset": "minimal" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(blocked_scaf.code, "profiling_required");
        assert!(blocked_scaf.message.contains("yes, skip user-profiling"));

        let green_lead = delegate_test_ticket_session(&rt, &green_ws);
        let blocked_plan = rt
            .call_in_workspace_with_session(
                &green_ws,
                "agent-1",
                Some(&green_lead),
                &json!({ "name": "plan.create", "arguments": { "title": "Blocked Plan" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(blocked_plan.code, "profiling_required");

        // 2a. Calling profile.skip without exact confirmation phrase is rejected (`confirmation_required`).
        let unconfirmed = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "profile.skip", "arguments": { "scope": "user", "skipped": true } }),
            )
            .await
            .unwrap_err();
        assert_eq!(unconfirmed.code, "confirmation_required");
        assert!(unconfirmed.message.contains("yes, skip user-profiling"));

        let wrong_phrase = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.skip",
                    "arguments": { "scope": "user", "skipped": true, "confirmation": "sure skip it" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(wrong_phrase.code, "confirmation_required");

        // 2b. Confirmed user-profiling skip unlocks user profiling, while project profiling still blocks.
        let skip_user = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.skip",
                    "arguments": {
                        "scope": "user",
                        "skipped": true,
                        "confirmation": "yes, skip user-profiling"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(skip_user["user_profile_skipped"], true);
        assert_eq!(skip_user["profiling_skipped"], false);

        let wf_after_user_skip = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_after_user_skip["current_stage"], "profile_onboarding");
        assert_eq!(
            wf_after_user_skip["active_profile"]["user_profiling_required"],
            false
        );
        assert_eq!(
            wf_after_user_skip["active_profile"]["project_profiling_required"],
            true
        );
        assert_eq!(
            wf_after_user_skip["next_recommended_action"]["tool"],
            "profile.set_project"
        );

        // 2c. Fresh (greenfield) project profiling is MANDATORY and CANNOT be skipped.
        let skip_green_proj = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.skip",
                    "arguments": {
                        "scope": "project",
                        "skipped": true,
                        "confirmation": "yes, skip project-profiling"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(skip_green_proj.code, "profiling_mandatory");

        // 2d. profile.set_project enforces user_confirmed=true and confidence_score >= 80.
        let unconfirmed_proj = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "confidence_score": 90
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(unconfirmed_proj.code, "confirmation_required");

        let low_conf_proj = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "user_confirmed": true,
                        "confidence_score": 75
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(low_conf_proj.code, "alignment_gate_failed");

        // 2e. Saving project profile with user_confirmed=true & confidence_score>=80 unlocks bootstrap_knowledge.
        let saved_green_proj = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "principles": ["KISS", "YAGNI"],
                        "user_confirmed": true,
                        "confidence_score": 85
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(saved_green_proj["saved"], true);
        assert_eq!(saved_green_proj["confidence_score"], 85);

        let wf_green_1 = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_green_1["current_stage"], "bootstrap_knowledge");
        assert_eq!(wf_green_1["active_profile"]["profiling_required"], false);

        // Re-enabling user profiling restores profile_onboarding on greenfield.
        rt.call_in_workspace(
            &green_ws,
            "agent-1",
            &json!({ "name": "profile.skip", "arguments": { "scope": "user", "skipped": false } }),
        )
        .await
        .unwrap();
        let wf_green_2 = rt
            .call_in_workspace(
                &green_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_green_2["current_stage"], "profile_onboarding");
        assert_eq!(
            wf_green_2["active_profile"]["user_profiling_required"],
            true
        );

        // 3. Existing (brownfield) workspace requires project profiling alignment (>= 80% & user_confirmed)
        //    after studying .knowledges/ and asking permission to study sources, before planning/tickets.
        let wf_brown_0 = rt
            .call_in_workspace(
                &brown_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_brown_0["current_stage"], "profile_onboarding");
        assert_eq!(wf_brown_0["active_profile"]["project_mode"], "brownfield");
        assert_eq!(
            wf_brown_0["active_profile"]["user_profiling_required"],
            false
        );
        assert_eq!(
            wf_brown_0["active_profile"]["project_profiling_required"],
            true
        );
        assert_eq!(
            wf_brown_0["next_recommended_action"]["tool"],
            "profile.set_project"
        );
        assert!(
            wf_brown_0["next_recommended_action"]["reason"]
                .as_str()
                .unwrap()
                .contains("permission")
        );

        // Brownfield blocks plan.create until project profiling is saved (or explicitly skipped).
        let brown_lead = delegate_test_ticket_session(&rt, &brown_ws);
        let blocked_brown_plan = rt
            .call_in_workspace_with_session(
                &brown_ws,
                "agent-1",
                Some(&brown_lead),
                &json!({ "name": "plan.create", "arguments": { "title": "Brownfield Blocked Plan" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(blocked_brown_plan.code, "profiling_required");

        // Brownfield profile.set_project also enforces user_confirmed & >= 80% confidence.
        let brown_low = rt
            .call_in_workspace(
                &brown_ws,
                "agent-1",
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "user_confirmed": true,
                        "confidence_score": 79
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(brown_low.code, "alignment_gate_failed");

        let brown_saved = rt
            .call_in_workspace(
                &brown_ws,
                "agent-1",
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "principles": ["KISS", "SRP"],
                        "user_confirmed": true,
                        "confidence_score": 80
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(brown_saved["saved"], true);
        assert_eq!(brown_saved["project_mode"], "brownfield");

        let wf_brown_1 = rt
            .call_in_workspace(
                &brown_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_brown_1["current_stage"], "bootstrap_knowledge");
        assert_eq!(
            wf_brown_1["next_recommended_action"]["tool"],
            "knowledge.scaffold"
        );

        // Writing a feature PRD in .knowledges/features/ satisfies tier1_ready -> transitions to planning.
        std::fs::create_dir_all(brown_dir.join(".knowledges/features")).unwrap();
        std::fs::write(
            brown_dir.join(".knowledges/features/billing_prd.md"),
            "# Billing — PRD\n",
        )
        .unwrap();
        let wf_brown_2 = rt
            .call_in_workspace(
                &brown_ws,
                "agent-1",
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf_brown_2["current_stage"], "planning");
        assert_eq!(wf_brown_2["knowledge"]["tier1_ready"], true);
        assert_eq!(wf_brown_2["next_recommended_action"]["tool"], "plan.create");

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn aud17_readonly_tools_exclusions_nonblocking_index_and_buffer_rules() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-aud17-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join("dist")).unwrap();
        std::fs::create_dir_all(proj.join("secrets")).unwrap();
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();

        std::fs::write(
            proj.join(".gitignore"),
            "ignored_by_git/
*.bak
",
        )
        .unwrap();
        std::fs::create_dir_all(proj.join("ignored_by_git")).unwrap();
        std::fs::write(
            proj.join("ignored_by_git/hidden.rs"),
            "pub fn hidden_git() {}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/backup.bak"),
            "old backup
",
        )
        .unwrap();
        std::fs::write(
            proj.join("dist/bundle.js"),
            "function distBundle() {}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("secrets/token.txt"),
            "SUPER_SECRET_TOKEN
",
        )
        .unwrap();
        std::fs::write(
            proj.join(".knowledges/docs/arch.md"),
            "# Arch
",
        )
        .unwrap();

        let lib_src = concat!(
            "use std::fmt;
",
            "
",
            "pub fn alpha(x: i32) -> i32 {
",
            "    x + 1
",
            "}
",
            "
",
            "pub fn beta(y: i32) -> i32 {
",
            "    y * 2
",
            "}
",
        );
        std::fs::write(proj.join("src/lib.rs"), lib_src).unwrap();

        // Large text file to test chunk/streaming reads (> 600 bytes)
        let mut big_text = String::new();
        for i in 1..=30 {
            big_text.push_str(&format!(
                "line-{i:02}: the quick brown fox jumps over lazy dog
"
            ));
        }
        std::fs::write(proj.join("src/notes.txt"), &big_text).unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "aud17-ws".into(),
                    title: "AUD17 Brownfield WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "aud17-ws".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: r#"["secrets/","dist"]"#.into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        // 1. file.list respects workspace read exclusions & .gitignore
        let listed = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "file.list", "arguments": { "recursive": true } }),
            )
            .await
            .unwrap();
        let entry_paths: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str())
            .collect();
        assert!(entry_paths.contains(&"src/lib.rs"));
        assert!(entry_paths.contains(&"src/notes.txt"));
        assert!(!entry_paths.iter().any(|p| p.contains("secrets/")));
        assert!(!entry_paths.iter().any(|p| p.contains("dist/")));
        assert!(!entry_paths.iter().any(|p| p.contains("ignored_by_git")));
        assert!(!entry_paths.iter().any(|p| p.ends_with(".bak")));

        // 2. file.read supports full, range, and streamable chunk modes
        let read_full = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "file.read", "arguments": { "path": "src/lib.rs", "mode": "full" } }),
            )
            .await
            .unwrap();
        assert_eq!(read_full["mode"], "full");
        assert_eq!(read_full["truncated"], false);
        assert_eq!(read_full["content"], lib_src);

        let read_range = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({
                    "name": "file.read",
                    "arguments": { "path": "src/lib.rs", "mode": "range", "start_line": 3, "end_line": 5 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(read_range["mode"], "range");
        assert_eq!(read_range["start_line"], 3);
        assert_eq!(read_range["end_line"], 5);
        assert!(
            read_range["content"]
                .as_str()
                .unwrap()
                .contains("pub fn alpha")
        );
        assert!(
            !read_range["content"]
                .as_str()
                .unwrap()
                .contains("pub fn beta")
        );

        let mut reassembled = String::new();
        let mut cursor = 0u64;
        loop {
            let chunk = rt
                .call_in_workspace(
                    &ws_id,
                    "worker-1",
                    &json!({
                        "name": "file.read",
                        "arguments": { "path": "src/notes.txt", "mode": "chunk", "cursor": cursor, "chunk_bytes": 256 }
                    }),
                )
                .await
                .unwrap();
            assert_eq!(chunk["mode"], "chunk");
            reassembled.push_str(chunk["content"].as_str().unwrap());
            if chunk["has_more"] == json!(true) {
                cursor = chunk["next_cursor"].as_u64().unwrap();
            } else {
                break;
            }
        }
        assert_eq!(reassembled, big_text);

        // Read exclusions block direct file.read
        let denied_secret = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "file.read", "arguments": { "path": "secrets/token.txt" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied_secret.code, "scope_denied");

        let denied_git = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "file.read", "arguments": { "path": "ignored_by_git/hidden.rs" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied_git.code, "scope_denied");

        // 3. code.grep finds matches with context while honoring read exclusions
        let grep_ok = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({
                    "name": "code.grep",
                    "arguments": { "pattern": "pub fn (alpha|beta)", "regex": true, "context_lines": 1 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(grep_ok["total_matches"], 2);
        assert!(grep_ok["matches"][0]["after"].as_array().is_some());

        let grep_secret = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "code.grep", "arguments": { "pattern": "SUPER_SECRET_TOKEN" } }),
            )
            .await
            .unwrap();
        assert_eq!(grep_secret["total_matches"], 0);

        // 4. Non-blocking workspace symbol index skips .gitignore & build/vendor dirs
        let sym_ok = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "symbol.find", "arguments": { "name": "alpha" } }),
            )
            .await
            .unwrap();
        assert_eq!(sym_ok["found"], true);

        let sym_hidden = rt
            .call_in_workspace(
                &ws_id,
                "worker-1",
                &json!({ "name": "symbol.find", "arguments": { "name": "hidden_git" } }),
            )
            .await
            .unwrap();
        assert_eq!(sym_hidden["found"], false);

        seed_test_project_profile(&proj);

        // 5. buffer.open optional expires_in_ms (default 10m) & symbol-scoped buffer.patch rules
        let sid = "17171717-1111-4222-8333-444444444444";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("lead-1"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let created = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead-1",
                Some(sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Update alpha symbol",
                        "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "alpha" }],
                        "knowledge_refs": [".knowledges/docs/arch.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = created["ticket_id"].as_str().unwrap().to_string();

        rt.call_in_workspace_with_session(
            &ws_id,
            "lead-1",
            Some(sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();

        // Open without expires_in_ms -> uses DEFAULT_VIRTUAL_SESSION_TTL_MS (600_000 ms)
        let opened = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead-1",
                Some(sid),
                &json!({
                    "name": "buffer.open",
                    "arguments": { "ticket_id": tid, "path": "src/lib.rs" }
                }),
            )
            .await
            .unwrap();
        assert!(opened["expires_at_ms"].as_i64().unwrap() > now_ms() + 300_000);

        // Patch top import/preamble on a symbol-scoped ticket -> ALLOWED
        let patch_import = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead-1",
                Some(sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/lib.rs",
                        "target": "use std::fmt;",
                        "replacement": "use std::fmt;
                use std::io;"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(patch_import["edit_count"], 1);

        // Patch inside target symbol `alpha` -> ALLOWED
        let patch_alpha = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead-1",
                Some(sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/lib.rs",
                        "target": "x + 1",
                        "replacement": "x + 10"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(patch_alpha["edit_count"], 2);

        // Patch outside target symbol (`beta`) -> REJECTED
        let patch_beta = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead-1",
                Some(sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": tid,
                        "path": "src/lib.rs",
                        "target": "y * 2",
                        "replacement": "y * 3"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(patch_beta.code, "buffer_error");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn custom_knowledge_dir_mcp_workflow_and_virtual_editor_guard() {
        let rt = runtime();
        rt.start_queue();
        let proj = std::env::temp_dir().join(format!(
            "mcp_studio_custom_kdir_mcp_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();

        let ws_id = {
            let conn = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("custom-specs-{}", short_id()),
                    title: "Custom Specs WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "custom-specs".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap();
            mcp_studio_storage::workspaces::update(
                conn.conn(),
                &ws.id,
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    knowledge_dir: Some(".specs".into()),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
            ws.id
        };

        let sid = delegate_test_ticket_session(&rt, &ws_id);
        {
            let conn = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
                conn.conn(),
                &ws_id,
                &sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap()
            .unwrap();
        }

        // 1. profile.set_project writes into `.specs/project-profile.md` (not `.knowledges/`)
        let saved = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "profile.set_project",
                    "arguments": {
                        "project_type": "backend_service",
                        "phase": "dev",
                        "stack_familiarity": "intermediate",
                        "principles": ["KISS", "SRP"],
                        "user_confirmed": true,
                        "confidence_score": 90
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(saved["path"], ".specs/project-profile.md");
        assert!(proj.join(".specs/project-profile.md").is_file());
        assert!(!proj.join(".knowledges").exists());

        // 2. knowledge.scaffold writes under `.specs/`
        let scaf = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "knowledge.scaffold",
                    "arguments": { "preset": "minimal", "project_name": "Custom Specs" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(scaf["knowledge_dir"], ".specs");
        assert!(proj.join(".specs/docs/architecture.md").is_file());

        // 3. workflow.status reports `knowledge_dir: ".specs"` and ready tiers
        let wf = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(wf["knowledge_dir"], ".specs");
        assert_eq!(wf["knowledge"]["project_profile_ready"], true);
        assert_eq!(wf["knowledge"]["tier1_ready"], true);

        // 4. ticket.create rejects `.specs/...` as a code target (`scope_denied`) and rejects wrong prefix `.knowledges/...`
        let bad_target = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Illegal specs edit",
                        "files": [{ "op": "update", "path": ".specs/docs/architecture.md" }],
                        "knowledge_refs": [".specs/docs/architecture.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_target.code, "scope_denied");

        let bad_ref = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Wrong ref prefix",
                        "files": [{ "op": "update", "path": "src/lib.rs" }],
                        "knowledge_refs": [".knowledges/docs/architecture.md"]
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_ref.code, "invalid_params");

        // 5. ticket.create succeeds with `.specs/docs/architecture.md` and `buffer.open` blocks `.specs/...`
        let ok_ticket = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Update ping helper",
                        "files": [{ "op": "update", "path": "src/lib.rs" }],
                        "knowledge_refs": [".specs/docs/architecture.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = ok_ticket["ticket_id"].as_str().unwrap().to_string();

        let blocked_buf = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.open",
                    "arguments": { "ticket_id": tid, "path": ".specs/docs/architecture.md" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(blocked_buf.code, "scope_denied");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn aud_t6_02_tool_registry_schema_idempotency_and_cross_ws_parity() {
        use std::collections::HashSet;

        let mut seen = HashSet::new();
        let session_prop = json!({ "type": ["string", "null"] });
        for def in TOOLS {
            assert!(
                seen.insert(def.name),
                "duplicate tool name registered in TOOLS: {}",
                def.name
            );
            let schema = crate::mcp_guides::tool_input_schema(def.name, session_prop.clone());
            assert_eq!(
                schema.get("type").and_then(|v| v.as_str()),
                Some("object"),
                "tool '{}' must expose an object inputSchema",
                def.name
            );
            assert!(
                schema
                    .get("properties")
                    .and_then(|v| v.as_object())
                    .is_some(),
                "tool '{}' must expose properties object in inputSchema",
                def.name
            );
        }

        // Every cross-workspace read tool must exist in TOOLS and be marked idempotent.
        for tool in mcp_studio_core::policy::CROSS_WORKSPACE_READ_TOOLS {
            assert!(
                seen.contains(*tool),
                "CROSS_WORKSPACE_READ_TOOLS contains unregistered tool '{tool}'"
            );
            assert!(
                mcp_studio_core::queue::is_tool_idempotent(tool),
                "CROSS_WORKSPACE_READ_TOOLS entry '{tool}' must be idempotent"
            );
        }

        // Canonical read-only tools must be idempotent; mutating & stale/removed names must not.
        for expected_idem in [
            "workflow.status",
            "profile.get",
            "ticket.read",
            "plan.read",
            "cmd.list",
            "cmd.status",
            "gh.pr_list",
            "gh.actions_list",
            "symbol.list",
            "symbol.references",
        ] {
            assert!(seen.contains(expected_idem), "missing tool {expected_idem}");
            assert!(
                mcp_studio_core::queue::is_tool_idempotent(expected_idem),
                "expected '{expected_idem}' to be idempotent"
            );
        }
        for expected_non_idem in [
            "ticket.create",
            "buffer.commit",
            "cmd.exec",
            "git.push",
            "gh.pr_create",
            "knowledge.write",
            "ticket.get",
            "plan.get",
            "gh.pr.list",
            "code.symbol",
        ] {
            assert!(
                !mcp_studio_core::queue::is_tool_idempotent(expected_non_idem),
                "'{expected_non_idem}' must not be marked idempotent"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t29_4_claim_reclaim_retry_80_pct_cap_and_l3_release_priority() {
        use mcp_studio_core::resources::{ClaimPriority, HostMetricsSnapshot, PressureLevel};

        const MIB: u64 = 1024 * 1024;
        let rt = runtime();

        // Set up workspace project_dir with source files for buffer.open / commit / symbol_index.
        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-t29-4-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join(".knowledges/docs")).unwrap();
        std::fs::write(
            proj.join(".knowledges/docs/spec.md"),
            "# Spec\n\nT-29.4 test fixture.\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();
        std::fs::write(proj.join("src/big.txt"), "x".repeat(16_384)).unwrap();

        let ws_id = DEFAULT_WORKSPACE.to_string();
        let sid = "sess-t29-4";
        {
            let conn = mcp_studio_core::lock(&rt.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
                    params![proj.to_string_lossy().as_ref(), ws_id],
                )
                .unwrap();
            mcp_studio_storage::mcp_sessions::upsert_session(
                conn.conn(),
                &ws_id,
                sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("t29-4"),
                "2025-06-18",
                3_600_000,
                now_ms(),
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn.conn(),
                &ws_id,
                sid,
                true,
                "user",
                Some("operator"),
                now_ms(),
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                conn.conn(),
                &ws_id,
                true,
                now_ms(),
            )
            .unwrap();
        }
        rt.set_job_command_policy(
            &ws_id,
            mcp_studio_core::policy::JobCommandPolicy::with_allowlist(["echo"]),
        );

        // Configure 100 MiB effective pool (75 MiB soft, 80 MiB hard, 20 MiB self_rss -> 60 MiB claimable).
        rt.governor.update_host_metrics(
            HostMetricsSnapshot {
                mem_total_bytes: 1_000 * MIB,
                mem_available_bytes: 80 * MIB,
                self_rss_bytes: 20 * MIB,
                cgroup_limit_bytes: None,
                psi_mem_some10: Some(0.0),
                psi_mem_full10: Some(0.0),
                psi_cpu_some10: Some(0.0),
                cpu_cores: 8,
            },
            1_000,
        );
        assert_eq!(rt.governor.level(), PressureLevel::Normal);

        // (a) Claim exceeding 80% triggers single-flight reclaim_for_pressure and succeeds on retry.
        let held_guard = Arc::new(Mutex::new(Some(
            rt.governor
                .try_claim(58 * MIB, ClaimPriority::Interactive)
                .unwrap(),
        )));
        let held_for_hook = Arc::clone(&held_guard);
        let hook_hits = Arc::new(AtomicUsize::new(0));
        let hook_hits_ref = Arc::clone(&hook_hits);
        rt.set_control_reclaim_hook(Arc::new(move |_lvl, _now, _shrink| {
            hook_hits_ref.fetch_add(1, Ordering::SeqCst);
            if let Some(g) = mcp_studio_core::lock(&held_for_hook).take() {
                let freed = g.bytes();
                drop(g);
                freed
            } else {
                0
            }
        }));

        let recovered_guard = rt
            .claim_memory(8 * MIB, ClaimPriority::Interactive)
            .await
            .expect("claim must succeed once single-flight reclaim frees 58 MiB");
        assert_eq!(recovered_guard.bytes(), 8 * MIB);
        assert_eq!(hook_hits.load(Ordering::SeqCst), 1);
        assert!(rt.governor.snapshot().reclaim_events_total >= 1);
        drop(recovered_guard);

        // (b) Claim that still exceeds the 80% hard ceiling fails cleanly with memory_pressure + retry_after_ms.
        let over_err = rt
            .claim_memory(70 * MIB, ClaimPriority::Interactive)
            .await
            .unwrap_err();
        assert_eq!(over_err.code, "memory_pressure");
        assert!(over_err.retry_after_ms.unwrap_or(0) > 0);
        assert!(rt.governor.snapshot().claim_rejected_total >= 1);

        // Create & open a ticket while healthy so we can commit/release it under L3 Critical.
        let ticket = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Commit under critical pressure",
                        "files": [{ "op": "update", "path": "src/lib.rs" }],
                        "knowledge_refs": [".knowledges/docs/spec.md"]
                    }
                }),
            )
            .await
            .unwrap();
        let tid = ticket["ticket_id"].as_str().unwrap().to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "ticket.claim",
                "arguments": { "ticket_id": tid }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": tid, "path": "src/lib.rs" }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "src/lib.rs",
                    "target": "{ 1 }",
                    "replacement": "{ 42 }"
                }
            }),
        )
        .await
        .unwrap();

        // (c) Escalate to L3 Critical (extreme survival_freeze + PSI full10 = 20.0).
        rt.governor.update_host_metrics(
            HostMetricsSnapshot {
                mem_total_bytes: 1_000 * MIB,
                mem_available_bytes: 10 * MIB,
                self_rss_bytes: 15 * MIB,
                cgroup_limit_bytes: None,
                psi_mem_some10: Some(35.0),
                psi_mem_full10: Some(20.0),
                psi_cpu_some10: Some(60.0),
                cpu_cores: 8,
            },
            2_000,
        );
        assert_eq!(rt.governor.level(), PressureLevel::Critical);
        assert!(rt.governor.snapshot().survival_freeze);
        assert_eq!(rt.effective_worker_limit(), 2);

        // Background symbol_index sync & job.start are shed cleanly with memory_pressure.
        let bg_idx_err = rt
            .sync_workspace_index_background(&ws_id, &proj, &[], now_ms())
            .await
            .unwrap_err();
        assert_eq!(bg_idx_err.code, "memory_pressure");
        assert!(bg_idx_err.retry_after_ms.unwrap_or(0) > 0);

        let bg_job_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "job.start",
                    "arguments": { "program": "echo", "args": ["shed"] }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bg_job_err.code, "memory_pressure");
        assert!(bg_job_err.retry_after_ms.unwrap_or(0) > 0);

        // New interactive file.read under survival_freeze is rejected cleanly with memory_pressure.
        let read_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "file.read",
                    "arguments": { "path": "src/big.txt" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(read_err.code, "memory_pressure");
        assert!(read_err.retry_after_ms.unwrap_or(0) > 0);

        // Release-priority `buffer.commit` and `ticket.release` MUST STILL SUCCEED under L3 Critical!
        let commit_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": { "ticket_id": tid }
                }),
            )
            .await
            .expect("buffer.commit must succeed under L3 Critical");
        assert_eq!(commit_ok["committed"], true);
        assert_eq!(
            std::fs::read_to_string(proj.join("src/lib.rs")).unwrap(),
            "pub fn ping() -> i32 { 42 }\n"
        );

        let rel_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(sid),
                &json!({
                    "name": "ticket.release",
                    "arguments": { "ticket_id": tid }
                }),
            )
            .await
            .expect("ticket.release must succeed under L3 Critical");
        assert_eq!(rel_ok["state"], "open");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn plan_c_mcp_hold_extend_under_review_and_priority_steering() {
        let rt = runtime();
        let proj = std::env::temp_dir().join(format!("mcp-plan-c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj);
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
        )
        .unwrap();
        seed_test_project_profile(&proj);

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("ws-planc-{}", std::process::id()),
                    title: "Plan C WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-planc".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            ws.id
        };

        let lead_sid = delegate_test_ticket_session(&rt, &ws_id);
        let worker_sid = "sess-plan-c-w1".to_string();
        let worker2_sid = "sess-plan-c-w2".to_string();
        let ts_now = now_ms();
        {
            let db = mcp_studio_core::lock(&rt.db);
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                &ws_id,
                &worker_sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("worker-sess"),
                "2025-06-18",
                3_600_000,
                ts_now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                &ws_id,
                &worker2_sid,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("worker-2-sess"),
                "2025-06-18",
                3_600_000,
                ts_now,
            )
            .unwrap();
        }

        // 1. Worker submits emergency request -> 3-min window -> Lead calls ticket.review_request -> under_review
        let req = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({
                    "name": "ticket.request",
                    "arguments": {
                        "title": "Beta bug",
                        "reason": "beta returns wrong value",
                        "urgency": "emergency",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/lib.rs", "symbol": "beta" }]
                    }
                }),
            )
            .await
            .unwrap();
        let req_id = req["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(req["review_window_ms"], 180_000);

        let rev = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead",
                Some(&lead_sid),
                &json!({
                    "name": "ticket.review_request",
                    "arguments": { "ticket_id": req_id }
                }),
            )
            .await
            .unwrap();
        assert_eq!(rev["state"], "under_review");
        assert_eq!(rev["emergency_at"], Value::Null);

        // Rejecting as `duplicate_resolved` without applied provenance fails
        let dup_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead",
                Some(&lead_sid),
                &json!({
                    "name": "ticket.reject_request",
                    "arguments": { "ticket_id": req_id, "reason": "duplicate_resolved" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(dup_err.code, "duplicate_not_applied");

        // Approve under_review ticket
        let app = rt
            .call_in_workspace_with_session(
                &ws_id,
                "lead",
                Some(&lead_sid),
                &json!({
                    "name": "ticket.approve_request",
                    "arguments": { "ticket_id": req_id, "open_to_others": true }
                }),
            )
            .await
            .unwrap();
        assert_eq!(app["state"], "open");

        // 2. Priority steering: steer req_id to worker2_sid -> worker sees ready_to_claim empty, worker2 sees my_priority
        rt.call_in_workspace_with_session(
            &ws_id,
            "lead",
            Some(&lead_sid),
            &json!({
                "name": "ticket.set_priority",
                "arguments": { "ticket_id": req_id, "priority_session_id": worker2_sid }
            }),
        )
        .await
        .unwrap();
        let w1_ws = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert!(
            w1_ws["tickets"]["my_priority"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            w1_ws["tickets"]["ready_to_claim"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let w2_ws = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(w2_ws["tickets"]["my_priority"].as_array().unwrap().len(), 1);
        assert_eq!(w2_ws["next_recommended_action"]["tool"], "ticket.claim");

        // 3. Worker-2 claims, opens buffer, patches, then claim expires -> enters hold -> extends once -> commits!
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": req_id } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "ticket.update",
                "arguments": { "ticket_id": req_id, "state": "in_progress" }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "buffer.open",
                "arguments": { "ticket_id": req_id, "path": "src/lib.rs", "expires_in_ms": 180_000 }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": req_id,
                    "path": "src/lib.rs",
                    "target": "pub fn beta() -> i32 { 2 }",
                    "replacement": "pub fn beta() -> i32 { 20 }"
                }
            }),
        )
        .await
        .unwrap();

        // Simulate 3-min window elapsing -> janitor puts ticket on hold (buffer NOT frozen)
        {
            let db = mcp_studio_core::lock(&rt.db);
            db.conn()
                .execute(
                    "UPDATE tickets SET claim_expires_at = 1 WHERE workspace_id = ?1 AND id = ?2",
                    params![&ws_id, &req_id],
                )
                .unwrap();
        }
        rt.run_janitor_tick(now_ms()).unwrap();

        let held_status = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({ "name": "workflow.status", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(
            held_status["next_recommended_action"]["tool"],
            "ticket.extend_claim"
        );

        let patch_held = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": req_id,
                        "path": "src/lib.rs",
                        "target": "20",
                        "replacement": "21"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(patch_held.code, "claim_on_hold");

        // Extend once (max 10 min) -> second extend rejected -> buffer commit succeeds with held edits!
        let ext_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({
                    "name": "ticket.extend_claim",
                    "arguments": { "ticket_id": req_id, "extend_ms": 600_000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(ext_ok["claim_extended_count"], 1);

        let ext_2nd = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({
                    "name": "ticket.extend_claim",
                    "arguments": { "ticket_id": req_id, "extend_ms": 60_000 }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(ext_2nd.code, "claim_extend_exhausted");

        let commit_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": { "ticket_id": req_id }
                }),
            )
            .await
            .unwrap();
        assert_eq!(commit_ok["committed"], true);
        assert!(
            std::fs::read_to_string(proj.join("src/lib.rs"))
                .unwrap()
                .contains("pub fn beta() -> i32 { 20 }")
        );

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn i2_plan_a_unified_stitch_replace_guard_and_discard_recovery() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp_studio_i2_plan_a_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/plan.md"), "# Plan A\n").unwrap();
        std::fs::write(
            proj.join("src/multi.rs"),
            "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\npub fn three() -> i32 { 3 }\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/target.rs"), "pub fn orig() -> i32 { 0 }\n").unwrap();
        seed_test_project_profile(&proj);

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("ws-plana-{}", std::process::id()),
                    title: "Plan A WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-plana".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            ws.id
        };
        let sid = delegate_test_ticket_session(&rt, &ws_id);

        // 1. I2-A.1: Three sequential length-shifting patches -> buffer.preview == disk bytes after commit.
        let t_multi = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Multi-patch parity",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/multi.rs" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_multi } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_multi, "path": "src/multi.rs" } }),
        )
        .await
        .unwrap();
        for (old, new) in [
            ("{ 1 }", "{ 100001 }"),
            ("{ 2 }", "{ 200002 }"),
            ("{ 3 }", "{ 300003 }"),
        ] {
            rt.call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": t_multi,
                        "path": "src/multi.rs",
                        "target": old,
                        "replacement": new
                    }
                }),
            )
            .await
            .unwrap();
        }
        let multi_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_multi, "path": "src/multi.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
        let multi_commit = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t_multi } }),
            )
            .await
            .unwrap();
        assert_eq!(multi_commit["committed"], true);
        assert_eq!(
            std::fs::read_to_string(proj.join("src/multi.rs")).unwrap(),
            multi_preview
        );

        // 2. I2-A.2: patch(start=0, end=0) rejected on non-empty update buffer without corrupting content,
        //    while mode="replace" and omitted start/end replace the entire file cleanly.
        let t_rep = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Whole-file replace and prepend guard",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/target.rs" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_rep } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
        )
        .await
        .unwrap();

        let guard_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": t_rep,
                        "path": "src/target.rs",
                        "start": 0,
                        "end": 0,
                        "replacement": "pub fn fresh() -> i32 { 9 }\n"
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(guard_err.code, "buffer_error");
        assert!(guard_err.message.contains("refusing to prepend"));

        let after_guard_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(after_guard_preview, "pub fn orig() -> i32 { 0 }\n");

        // Explicit mode='replace' replaces cleanly without prepending.
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_rep,
                    "path": "src/target.rs",
                    "mode": "replace",
                    "replacement": "pub fn fresh_v1() -> i32 { 9 }\n"
                }
            }),
        )
        .await
        .unwrap();

        // Omitting start/end/target also performs whole-file replacement cleanly.
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_rep,
                    "path": "src/target.rs",
                    "replacement": "pub fn fresh_v2() -> i32 { 99 }\n"
                }
            }),
        )
        .await
        .unwrap();
        let rep_preview = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.preview", "arguments": { "ticket_id": t_rep, "path": "src/target.rs" } }),
            )
            .await
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(rep_preview, "pub fn fresh_v2() -> i32 { 99 }\n");
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t_rep } }),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(proj.join("src/target.rs")).unwrap(),
            "pub fn fresh_v2() -> i32 { 99 }\n"
        );

        // 3. I2-A.3: preflight fail -> buffer.discard -> reopen -> re-patch -> commit succeeds without first-committer-wins.
        let t_rec = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Preflight fail discard recovery",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "create", "path": "src/created_recover.rs" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_rec } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_rec,
                    "path": "src/created_recover.rs",
                    "replacement": "pub fn broken( -> {\n"
                }
            }),
        )
        .await
        .unwrap();
        let pf_err = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t_rec } }),
            )
            .await
            .unwrap_err();
        assert_eq!(pf_err.code, "commit_failed");
        assert!(pf_err.message.contains("preflight failed"));

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.discard", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": t_rec, "path": "src/created_recover.rs" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": t_rec,
                    "path": "src/created_recover.rs",
                    "replacement": "pub fn recovered() -> i32 { 7 }\n"
                }
            }),
        )
        .await
        .unwrap();
        let rec_commit = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&sid),
                &json!({ "name": "buffer.commit", "arguments": { "ticket_id": t_rec } }),
            )
            .await
            .unwrap();
        assert_eq!(rec_commit["committed"], true);
        assert_eq!(
            std::fs::read_to_string(proj.join("src/created_recover.rs")).unwrap(),
            "pub fn recovered() -> i32 { 7 }\n"
        );

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn i2_b_go_preflight_skip_flag_and_go_checker_with_import_cycle_and_tests() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp-studio-i2-b-go-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::write(proj.join(".knowledges/plan.md"), "# Plan B Test\n").unwrap();
        seed_test_project_profile(&proj);
        std::fs::create_dir_all(proj.join("pkg")).unwrap();
        std::fs::write(proj.join("go.mod"), "module example.com/i2b\n\ngo 1.22\n").unwrap();
        std::fs::write(
            proj.join("pkg/math.go"),
            "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("pkg/math_test.go"),
            "package pkg\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n",
        )
        .unwrap();

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("ws-planb-{}", std::process::id()),
                    title: "I2-B Go Workspace".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-planb".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            ws.id
        };
        let sid = delegate_test_ticket_session(&rt, &ws_id);
        let ws_id = ws_id.as_str();
        let sid = sid.as_str();

        // 1. I2-B.1 & I2-B.2: broken Go file is still rejected when `check_diagnostics: false`
        //    (error reports tree-sitter-go version + gofmt -e), and only bypasses syntax gate
        //    when `skip_syntax_preflight: true` is passed explicitly.
        let tid = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Edit Go file",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "create", "path": "pkg/broken.go" }]
                    }
                }),
            )
            .await
            .unwrap()["ticket_id"]
            .as_str()
            .unwrap()
            .to_string();

        rt.call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({ "name": "buffer.open", "arguments": { "ticket_id": tid, "path": "pkg/broken.go" } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            ws_id,
            "agent-go",
            Some(sid),
            &json!({
                "name": "buffer.patch",
                "arguments": {
                    "ticket_id": tid,
                    "path": "pkg/broken.go",
                    "replacement": "package pkg\n\nfunc Broken( {\n"
                }
            }),
        )
        .await
        .unwrap();

        let err = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": {
                        "ticket_id": tid,
                        "check_diagnostics": false
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "commit_failed");
        assert!(
            err.message.contains("tree-sitter-go v"),
            "syntax error must report tree-sitter-go version: {}",
            err.message
        );
        assert!(
            err.message.contains("gofmt -e"),
            "syntax error must include gofmt -e verification: {}",
            err.message
        );
        assert!(!proj.join("pkg/broken.go").exists());

        // Explicit `skip_syntax_preflight: true` overrides the syntax gate independently of `check_diagnostics`.
        let skipped = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "buffer.commit",
                    "arguments": {
                        "ticket_id": tid,
                        "check_diagnostics": false,
                        "skip_syntax_preflight": true
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(skipped["committed"], true);
        assert_eq!(skipped["syntax_preflight_skipped"], true);
        assert!(proj.join("pkg/broken.go").exists());
        std::fs::remove_file(proj.join("pkg/broken.go")).unwrap();

        // 2. I2-B.3: Clean Go workspace with `checker: "auto"` + `run_tests: true` runs go build,
        //    go vet, and `go test ./...` via background job integration.
        let clean_check = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "ticket.check",
                    "arguments": {
                        "checker": "auto",
                        "run_tests": true,
                        "max_wait_ms": 15000
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(clean_check["diagnostic_summary"]["checker"], "go");
        assert_eq!(clean_check["diagnostic_summary"]["errors"], 0);
        assert_eq!(clean_check["test_job"]["status"], "succeeded");
        assert_eq!(clean_check["test_job"]["exit_code"], 0);

        // 3. I2-B.3: Cross-file type error maps to enclosing Go symbol via `checker: "go"`.
        std::fs::write(
            proj.join("pkg/caller.go"),
            "package pkg\n\nfunc BadCaller() int {\n\treturn Add(\"wrong\", 2)\n}\n",
        )
        .unwrap();
        let type_check = rt
            .call_in_workspace_with_session(
                ws_id,
                "agent-go",
                Some(sid),
                &json!({
                    "name": "ticket.check",
                    "arguments": {
                        "checker": "go",
                        "run_tests": true
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(type_check["diagnostic_summary"]["checker"], "go");
        assert!(type_check["diagnostic_summary"]["errors"].as_u64().unwrap() >= 1);
        assert_eq!(type_check["diagnostics"][0]["file"], "pkg/caller.go");
        assert_eq!(type_check["diagnostics"][0]["symbol"], "BadCaller");
        assert_eq!(type_check["test_job"]["skipped"], true);
        std::fs::remove_file(proj.join("pkg/caller.go")).unwrap();

        // 4. I2-B.3: Cross-package import cycle detected under both `checker: "auto"` and `checker: "go"`.
        std::fs::create_dir_all(proj.join("cyca")).unwrap();
        std::fs::create_dir_all(proj.join("cycb")).unwrap();
        std::fs::write(
            proj.join("cyca/a.go"),
            "package cyca\nimport \"example.com/i2b/cycb\"\nfunc A() int { return cycb.B() }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("cycb/b.go"),
            "package cycb\nimport \"example.com/i2b/cyca\"\nfunc B() int { return cyca.A() }\n",
        )
        .unwrap();

        for checker in ["auto", "go"] {
            let cyc_check = rt
                .call_in_workspace_with_session(
                    ws_id,
                    "agent-go",
                    Some(sid),
                    &json!({
                        "name": "ticket.check",
                        "arguments": { "checker": checker }
                    }),
                )
                .await
                .unwrap();
            assert_eq!(cyc_check["diagnostic_summary"]["checker"], "go");
            assert!(cyc_check["diagnostic_summary"]["errors"].as_u64().unwrap() >= 1);
            let has_cycle = cyc_check["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "import_cycle");
            assert!(
                has_cycle,
                "checker={checker} must report import_cycle diagnostic: {cyc_check}"
            );
        }

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn t37_2_manifest_env_knowledge_read_and_capability_claiming() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp_studio_t37_2_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join(".knowledges/plan.md"), "# Plan\n").unwrap();
        std::fs::write(proj.join(".knowledges/threat.md"), "# Threat Model\n").unwrap();
        std::fs::write(proj.join("src/xs.rs"), "pub fn xs() -> bool { true }\n").unwrap();
        std::fs::write(proj.join("src/sec.rs"), "pub fn sec() -> bool { true }\n").unwrap();
        std::fs::write(proj.join("src/wave.rs"), "pub fn wave() -> bool { true }\n").unwrap();
        seed_test_project_profile(&proj);

        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("ws-t37-2-{}", std::process::id()),
                    title: "T37.2 WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-t37-2".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                100,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, 100).unwrap();
            mcp_studio_storage::capability::set_workspace_policy(
                db.conn(),
                &ws.id,
                &mcp_studio_core::capability::WorkspaceCapabilityPolicy {
                    on_prem_providers: vec!["local-vllm".into()],
                    on_prem_endpoint_prefixes: vec!["https://vllm.local".into()],
                    on_prem_credential_tags: vec!["corp-vllm".into()],
                    ..mcp_studio_core::capability::WorkspaceCapabilityPolicy::default()
                },
                "user",
                Some("operator"),
                100,
            )
            .unwrap();
            ws.id
        };

        let planner_sid = delegate_test_ticket_session(&rt, &ws_id);
        let worker_sid = mcp_studio_storage::mcp_sessions::new_uuid();
        let worker2_sid = mcp_studio_storage::mcp_sessions::new_uuid();
        {
            let db = mcp_studio_core::lock(&rt.db);
            let now = now_ms();
            for (sid, agent) in [(&worker_sid, "worker-1"), (&worker2_sid, "worker-2")] {
                mcp_studio_storage::mcp_sessions::upsert_session(
                    db.conn(),
                    &ws_id,
                    sid,
                    mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                    Some(agent),
                    "2025-06-18",
                    mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                    now,
                )
                .unwrap();
            }
        }

        // 1. Planner creates XS (default), S (strict on_prem + expertise + env), and L (planner-only) tickets.
        let t_xs = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&planner_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Quick docs fix",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/xs.rs" }]
                    }
                }),
            )
            .await
            .unwrap();
        let t_xs_id = t_xs["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(t_xs["effort_estimate"], "xs");

        let t_s = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&planner_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Security hardening",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/sec.rs" }],
                        "effort_estimate": "s",
                        "min_context": 100000,
                        "min_reasoning": "high",
                        "provider_policy": "on_prem_only",
                        "expertise_refs": [".knowledges/threat.md"],
                        "env_requirements": ["mlock"],
                        "completion_proof": "cargo test --workspace"
                    }
                }),
            )
            .await
            .unwrap();
        let t_s_id = t_s["ticket_id"].as_str().unwrap().to_string();
        assert_eq!(t_s["effort_estimate"], "s");
        assert_eq!(t_s["provider_policy"], "on_prem_only");
        assert_eq!(t_s["expertise_refs"], json!([".knowledges/threat.md"]));
        assert_eq!(t_s["env_requirements"], json!(["mlock"]));

        let t_l = rt
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                Some(&planner_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Wave refactor",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/wave.rs" }],
                        "effort_estimate": "l"
                    }
                }),
            )
            .await
            .unwrap();
        let t_l_id = t_l["ticket_id"].as_str().unwrap().to_string();

        // ticket.list and ticket.read expose F37 metadata.
        let list = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.list", "arguments": {} }),
            )
            .await
            .unwrap();
        let listed_s = list
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == t_s_id)
            .unwrap();
        assert_eq!(listed_s["min_context"], 100000);
        assert_eq!(listed_s["min_reasoning"], "high");

        let read_s = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.read", "arguments": { "ticket_id": t_s_id } }),
            )
            .await
            .unwrap();
        assert_eq!(read_s["completion_proof"], "cargo test --workspace");

        // 2. Worker registers manifest with spoofed on_prem + cheap cloud + mid verified on_prem + frontier verified on_prem.
        let manifest_resp = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({
                    "name": "session.set_manifest",
                    "arguments": {
                        "available_window": "30min",
                        "models": [
                            {
                                "model_entry_key": "spoofed-local",
                                "model_name": "fake-local",
                                "provider": "other-cloud",
                                "family": "fake",
                                "effort": "xhigh",
                                "context_window": 200000,
                                "cost_class": "free",
                                "privacy": "on_prem",
                                "endpoint_hint": "https://vllm.local.spoofed/v1",
                                "verified_on_prem": true
                            },
                            {
                                "model_entry_key": "cheap-cloud",
                                "model_name": "mini",
                                "provider": "cloud-a",
                                "family": "mini",
                                "effort": "low",
                                "context_window": 64000,
                                "cost_class": "low",
                                "privacy": "cloud"
                            },
                            {
                                "model_entry_key": "verified-mid",
                                "model_name": "hermes-70b",
                                "provider": "local-vllm",
                                "family": "hermes",
                                "raw_effort": "thinking_budget:8192",
                                "context_window": 128000,
                                "cost_class": "low",
                                "privacy": "on_prem"
                            },
                            {
                                "model_entry_key": "verified-frontier",
                                "model_name": "hermes-405b",
                                "provider": "local-vllm",
                                "family": "hermes",
                                "effort": "xhigh",
                                "context_window": 256000,
                                "cost_class": "frontier",
                                "privacy": "on_prem"
                            }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
        let saved_models = manifest_resp["models"].as_array().unwrap();
        assert_eq!(
            saved_models
                .iter()
                .find(|m| m["model_entry_key"] == "spoofed-local")
                .unwrap()["verified_on_prem"],
            false
        );
        assert_eq!(
            saved_models
                .iter()
                .find(|m| m["model_entry_key"] == "verified-mid")
                .unwrap()["verified_on_prem"],
            true
        );
        assert_eq!(
            saved_models
                .iter()
                .find(|m| m["model_entry_key"] == "verified-mid")
                .unwrap()["effort"],
            "high"
        );

        // 3. Claim on t_s before reading expertise_ref and reporting env -> capability_rejected.
        let rej = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
            )
            .await
            .unwrap_err();
        assert_eq!(rej.code, "capability_rejected");
        let rej_list = rej.data.as_ref().unwrap()["rejections"].as_array().unwrap();
        assert!(
            rej_list
                .iter()
                .any(|r| r["code"] == "missing_expertise_read"),
            "expected missing_expertise_read in {rej_list:?}"
        );
        assert!(
            rej_list
                .iter()
                .any(|r| r["code"] == "missing_env_requirement"),
            "expected missing_env_requirement in {rej_list:?}"
        );

        // 4. Worker reports env + reads expertise via knowledge.read -> auto-picks cheapest verified on_prem model.
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "session.set_env_report",
                "arguments": { "env_report": { "mlock": true } }
            }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "knowledge.read", "arguments": { "path": "threat.md" } }),
        )
        .await
        .unwrap();

        let before_s = now_ms();
        let claim_s = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
            )
            .await
            .unwrap();
        assert_eq!(claim_s["state"], "claimed");
        assert_eq!(claim_s["selected_model_key"], "verified-mid");
        let s_exp = claim_s["claim_expires_at"].as_i64().unwrap();
        assert!(
            s_exp >= before_s + mcp_studio_core::capability::DEFAULT_S_CLAIM_WINDOW_MS - 1_000,
            "expected ~30m lease for effort=s, got delta {}",
            s_exp - before_s
        );

        // 5. Release and test model_override (valid override succeeds, spoofed override rejects).
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({ "name": "ticket.release", "arguments": { "ticket_id": t_s_id, "reason": "test override" } }),
        )
        .await
        .unwrap();
        let bad_ov = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({
                    "name": "ticket.claim",
                    "arguments": { "ticket_id": t_s_id, "model_override": "spoofed-local" }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_ov.code, "capability_rejected");

        let ok_ov = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({
                    "name": "ticket.claim",
                    "arguments": { "ticket_id": t_s_id, "model_override": "verified-frontier" }
                }),
            )
            .await
            .unwrap();
        assert_eq!(ok_ov["selected_model_key"], "verified-frontier");

        // 6. file.read on .knowledges/plan.md records session_knowledge_reads for worker2,
        //    and claiming XS grants 3-minute lease.
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-2",
            Some(&worker2_sid),
            &json!({ "name": "file.read", "arguments": { "path": "./.knowledges/plan.md", "mode": "full" } }),
        )
        .await
        .unwrap();
        {
            let db = mcp_studio_core::lock(&rt.db);
            let reads = mcp_studio_storage::capability::list_knowledge_read_paths(
                db.conn(),
                &ws_id,
                &worker2_sid,
            )
            .unwrap();
            assert!(reads.contains(".knowledges/plan.md"), "reads={reads:?}");
        }

        let before_xs = now_ms();
        let claim_xs = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-2",
                Some(&worker2_sid),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_xs_id } }),
            )
            .await
            .unwrap();
        let xs_exp = claim_xs["claim_expires_at"].as_i64().unwrap();
        assert!(
            xs_exp >= before_xs + mcp_studio_core::capability::DEFAULT_XS_CLAIM_WINDOW_MS - 1_000
                && xs_exp
                    <= before_xs + mcp_studio_core::capability::DEFAULT_XS_CLAIM_WINDOW_MS + 10_000,
            "expected ~3m lease for effort=xs, got delta {}",
            xs_exp - before_xs
        );

        // 7. effort=l rejects self-claim until planner steers priority_session_id with wave window.
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(&worker_sid),
            &json!({
                "name": "session.set_env_report",
                "arguments": { "env_report": { "mlock": true }, "available_window": "wave" }
            }),
        )
        .await
        .unwrap();
        let l_rej = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_l_id } }),
            )
            .await
            .unwrap_err();
        assert_eq!(l_rej.code, "capability_rejected");
        assert!(
            l_rej.data.as_ref().unwrap()["rejections"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == "effort_planner_assigned_only")
        );

        rt.call_in_workspace_with_session(
            &ws_id,
            "agent-1",
            Some(&planner_sid),
            &json!({
                "name": "ticket.set_priority",
                "arguments": { "ticket_id": t_l_id, "priority_session_id": worker_sid }
            }),
        )
        .await
        .unwrap();
        let l_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(&worker_sid),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_l_id } }),
            )
            .await
            .unwrap();
        assert_eq!(l_ok["state"], "claimed");

        std::fs::remove_dir_all(&proj).ok();
    }

    #[tokio::test]
    async fn p1_catalog_normalization_and_effort_s_editor_auto_extend() {
        let rt = runtime();
        rt.start_queue();

        let proj = std::env::temp_dir().join(format!(
            "mcp_studio_p1_gate_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(proj.join(".knowledges")).unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join(".knowledges/plan.md"),
            "# Plan
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/s_task.rs"),
            "pub fn s_task() -> bool { false }
",
        )
        .unwrap();
        seed_test_project_profile(&proj);

        let planner_sid = "sess-p1-planner";
        let worker_sid = "sess-p1-worker";
        let now = now_ms();
        let ws_id = {
            let db = mcp_studio_core::lock(&rt.db);
            let ws = mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: format!("ws-p1-{}", std::process::id()),
                    title: "P1 WS".into(),
                    description: String::new(),
                    project_dir: proj.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-p1".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "none".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now,
            )
            .unwrap();
            mcp_studio_storage::profile::set_workspace_profiling_skipped(
                db.conn(),
                &ws.id,
                true,
                now,
            )
            .unwrap();
            mcp_studio_storage::profile::set_user_profile_skipped(db.conn(), true, now).unwrap();
            for (sid, agent, is_planner) in [
                (planner_sid, "planner-1", true),
                (worker_sid, "worker-1", false),
            ] {
                mcp_studio_storage::mcp_sessions::upsert_session(
                    db.conn(),
                    &ws.id,
                    sid,
                    mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                    Some(agent),
                    "2025-06-18",
                    mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                    now,
                )
                .unwrap();
                if is_planner {
                    mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                        db.conn(),
                        &ws.id,
                        sid,
                        true,
                        "user",
                        Some("operator"),
                        now,
                    )
                    .unwrap()
                    .unwrap();
                }
            }
            // Insert provider-specific override into model_effort_catalog (wildcard 'fast' is 'low').
            db.conn()
                .execute(
                    "INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort, budget_min, budget_max, notes, updated_at)
                     VALUES ('custom-prov', 'fast', 'xhigh', NULL, NULL, 'Custom override', ?1)",
                    params![now],
                )
                .unwrap();
            ws.id
        };

        // 1. session.set_manifest resolves raw_effort using SQLite model_effort_catalog override.
        let man = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(worker_sid),
                &json!({
                    "name": "session.set_manifest",
                    "arguments": {
                        "available_window": "30min",
                        "models": [{
                            "model_name": "custom-model",
                            "provider": "custom-prov",
                            "family": "cm",
                            "raw_effort": "fast",
                            "context_window": 128000,
                            "cost_class": "medium",
                            "privacy": "cloud"
                        }]
                    }
                }),
            )
            .await
            .unwrap();
        let saved_model = &man["models"][0];
        assert_eq!(saved_model["effort"], "xhigh");
        assert_eq!(saved_model["model_entry_key"], "custom-prov/cm@xhigh");

        // 2. Expired effort=s claim auto-extends transparently during buffer.patch (no claim_on_hold).
        let t_s = rt
            .call_in_workspace_with_session(
                &ws_id,
                "planner-1",
                Some(planner_sid),
                &json!({
                    "name": "ticket.create",
                    "arguments": {
                        "title": "Effort S virtual edit auto-extend",
                        "knowledge_refs": [".knowledges/plan.md"],
                        "files": [{ "op": "update", "path": "src/s_task.rs" }],
                        "effort_estimate": "s"
                    }
                }),
            )
            .await
            .unwrap();
        let t_s_id = t_s["ticket_id"].as_str().unwrap().to_string();

        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(worker_sid),
            &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_s_id } }),
        )
        .await
        .unwrap();
        rt.call_in_workspace_with_session(
            &ws_id,
            "worker-1",
            Some(worker_sid),
            &json!({
                "name": "buffer.open",
                "arguments": {
                    "ticket_id": t_s_id,
                    "path": "src/s_task.rs",
                    "expires_in_ms": 60000
                }
            }),
        )
        .await
        .unwrap();

        let past_exp = now_ms() - 1_000;
        {
            let db = mcp_studio_core::lock(&rt.db);
            db.conn()
                .execute(
                    "UPDATE tickets SET claim_expires_at = ?1 WHERE workspace_id = ?2 AND id = ?3",
                    params![past_exp, ws_id, t_s_id],
                )
                .unwrap();
        }

        let patch_ok = rt
            .call_in_workspace_with_session(
                &ws_id,
                "worker-1",
                Some(worker_sid),
                &json!({
                    "name": "buffer.patch",
                    "arguments": {
                        "ticket_id": t_s_id,
                        "path": "src/s_task.rs",
                        "mode": "replace",
                        "replacement": "pub fn s_task() -> bool { true }\n"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(patch_ok["path"], "src/s_task.rs");

        {
            let db = mcp_studio_core::lock(&rt.db);
            let t_after = repo::get_ticket(db.conn(), &ws_id, &t_s_id)
                .unwrap()
                .unwrap();
            assert_eq!(t_after.claim_hold_at, None);
            assert_eq!(t_after.claim_extended_count, 1);
            assert!(
                t_after.claim_expires_at.unwrap()
                    >= now_ms() + mcp_studio_core::capability::DEFAULT_S_CLAIM_WINDOW_MS - 10_000
            );
            let auto_audit: i64 = db
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim_auto_extended'",
                    params![ws_id, t_s_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(auto_audit, 1);
        }

        std::fs::remove_dir_all(&proj).ok();
    }
}
