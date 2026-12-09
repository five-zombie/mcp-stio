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

pub type EscalatedEmergency = mcp_studio_storage::tickets::EscalatedEmergency;
pub type JanitorTickEvents = (u32, u32, Vec<EscalatedEmergency>);

/// Returns true when the tool mutates ticket lifecycle (`ticket.create`, `ticket.delete`,
/// `ticket.freeze`) or plan lifecycle (`plan.create`, `plan.update`, `plan.promote`) and therefore
/// requires explicit per-session delegation from the workspace Connected Sessions panel.
pub fn requires_ticket_create_delegation(tool: &str) -> bool {
    matches!(
        tool,
        "ticket.create"
            | "ticket.delete"
            | "ticket.freeze"
            | "ticket.approve_request"
            | "ticket.reject_request"
            | "ticket.release_ownership"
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
        description: "Read the active combined Global User Profile (SQLite) and Project Profile (<knowledge_dir>/project-profile.md), compact constitution digest, audit_due status, and offline-safe audit skill recommendations (D41).",
    },
    ToolDef {
        name: "profile.set_user",
        description: "Create or update the singleton Global User Profile in SQLite (role, engineering_maturity, autonomy_level, tradeoff_bias, communication_style, pushback_level, negative_constraints; never written to git repos, D41).",
    },
    ToolDef {
        name: "profile.set_project",
        description: "Create or update Tier 0 <knowledge_dir>/project-profile.md with structured YAML frontmatter, auto-sync map.json & README.md, optionally record offline-safe audit skills, and return phase recalibration hints (D41).",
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
        description: "Worker bugfix request without ticket.create delegation (D40): requires reason, knowledge_refs, files manifest (path/symbol), and urgency ('normal' unlimited | 'emergency' max 5 active/session with 1-minute lead review window).",
    },
    ToolDef {
        name: "ticket.approve_request",
        description: "Lead Planner approves a 'requested' bugfix ticket into 'open' (optionally open_to_others=true to clear created_by_session_id, D40).",
    },
    ToolDef {
        name: "ticket.reject_request",
        description: "Lead Planner rejects a 'requested' bugfix ticket into 'cancelled' with a mandatory reason and notifies the creator session (D40).",
    },
    ToolDef {
        name: "ticket.release_ownership",
        description: "Lead Planner clears created_by_session_id and opens a creator-locked requested/emergency/open ticket to all workers (D40).",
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
        description: "Check pending notices + reference staleness before committing.",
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
        description: "Apply a byte-range patch to an open virtual buffer.",
    },
    ToolDef {
        name: "buffer.preview",
        description: "Preview materialized virtual buffer contents without writing to disk.",
    },
    ToolDef {
        name: "buffer.commit",
        description: "Atomically commit an active ticket buffer after preflight; reports excluded pending tickets.",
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
        name: "job.start",
        description: "Run a long command/verification in the background; return a job_id quickly + a completion notice when done (A9).",
    },
    ToolDef {
        name: "job.status",
        description: "Check the status, heartbeat, exit_code, and latest output tail of a background job.",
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
        name: "session.alias",
        description: "Set or rename a human-friendly alias (e.g. 'Sinta') for the current active agent session (D29).",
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
    /// Virtual editor runtime (BufferStore + CommitPipeline + AST symbols, D28 / T-9.5).
    pub virtual_editor: Mutex<crate::virtual_editor::VirtualEditorManager>,
    /// Maximum byte budget for symbol query payloads (`T-10.4`).
    pub symbol_info_budget: AtomicUsize,
    /// Maximum character budget for MCP tool text responses (`T-10.4`).
    pub default_max_tool_answer_chars: AtomicUsize,
    /// Outbound SSRF policy for JWKS/OAuth fetches (default blocks loopback/private/metadata).
    ssrf_policy: Mutex<mcp_studio_core::proxy::SsrfPolicy>,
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
        Arc::new(ToolRuntime {
            db: Mutex::new(db),
            metrics: Metrics::default(),
            ws_metrics: Mutex::new(HashMap::new()),
            tool_policies: Mutex::new(HashMap::new()),
            job_command_policies: Mutex::new(HashMap::new()),
            quotas: Mutex::new(mcp_studio_core::policy::QuotaTracker::default()),
            trusted_dir_projects,
            max_contract_mutations: 2,
            lease_ms: 30 * 60 * 1000,
            timeout_ms,
            ping_pong_window_ms: 180_000,
            ping_pong_threshold: 3,
            token_pepper,
            master_key,
            jobs: mcp_studio_core::jobs::BackgroundJobs::new(),
            virtual_editor: Mutex::new(crate::virtual_editor::VirtualEditorManager::new(
                std::env::temp_dir().join(format!("mcp-studio-buffers-{}", std::process::id())),
            )),
            symbol_info_budget: AtomicUsize::new(32_768),
            default_max_tool_answer_chars: AtomicUsize::new(32_768),
            ssrf_policy: Mutex::new(mcp_studio_core::proxy::SsrfPolicy::default()),
            replay_policy: Mutex::new(mcp_studio_core::queue::ReplayPolicy::None),
            boot_replay: Mutex::new(None),
            queue: OnceLock::new(),
        })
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
    pub fn run_janitor_tick_with_events(&self, now: i64) -> Result<JanitorTickEvents, String> {
        let (stats, escalated, reopened_pairs, pending_pairs) = {
            let conn = mcp_studio_core::lock(&self.db);
            let (_expired_sessions, reopened) =
                mcp_studio_storage::mcp_sessions::expire_idle_sessions(conn.conn(), now)
                    .map_err(|e| e.to_string())?;
            let (released, deleted, escalated) =
                repo::janitor_run_with_events(conn.conn(), now).map_err(|e| e.to_string())?;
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
                reopened,
                pairs,
            )
        };
        if !reopened_pairs.is_empty() || !pending_pairs.is_empty() {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            for (ws_id, tid) in reopened_pairs {
                // Best-effort buffer discard when idle session expires and ticket reopens.
                let _ = ve.discard_buffer(&ws_id, &tid);
            }
            for (ws_id, tid) in pending_pairs {
                ve.freeze_ticket(&ws_id, &tid);
            }
        }
        Ok((stats.0, stats.1, escalated))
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
        let q = Queue::start(QueueConfig::default(), executor);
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

        let result = if job.tool == "job.wait" {
            self.handle_job_wait(&job.workspace_id, &job.args).await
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
        rx.await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "worker is gone")))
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

        if matches!(
            tool,
            "knowledge.scaffold" | "knowledge.write" | "plan.create" | "ticket.create"
        ) {
            self.require_profiling_gate(workspace_id)?;
        }

        // Tools that touch VirtualEditorManager or filesystem outside DB lock are handled
        // via dedicated helpers so `self.db` and `self.virtual_editor` locks never nest.
        match tool {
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
                return self.handle_file_read(workspace_id, args);
            }
            "file.list" => {
                return self.handle_file_list(workspace_id, args);
            }
            "code.grep" => {
                return self.handle_code_grep(workspace_id, args);
            }
            "symbol.list" | "symbol.find" | "symbol.references" => {
                return self.handle_symbol_query(workspace_id, tool, args);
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
            | "profile.mark_audit_done" => {
                return self.handle_profile_tool(workspace_id, tool, session_id, args, now);
            }
            "plan.create" | "plan.update" | "plan.list" | "plan.read" | "plan.validate"
            | "plan.promote" => {
                return self.handle_plan_tool(workspace_id, tool, agent_id, args, now);
            }
            "knowledge.list" | "knowledge.read" | "knowledge.write" | "knowledge.scaffold" => {
                return self.handle_knowledge_tool(workspace_id, tool, session_id, args, now);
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
            _ => {}
        }

        let conn = mcp_studio_core::lock(&self.db);
        let conn = conn.conn();

        // Phase 9 (T-9.4 / D29): auto renew_lease when an active session/agent invokes a tool on its own
        // non-expired claimed/in_progress ticket (never silently renews an already-expired ticket).
        if let Some(tid) = arg("ticket_id")
            && !matches!(tool, "ticket.claim" | "ticket.release")
            && let Ok(Some(t)) = repo::get_ticket(conn, workspace_id, &tid)
            && ticket_owned_by(&t, agent_id, session_id)
            && matches!(t.state.as_str(), "claimed" | "in_progress")
            && t.claim_expires_at.is_none_or(|exp| exp > now)
        {
            let renew_ttl = match t.claim_expires_at {
                Some(exp) if exp - now <= domain::MAX_VIRTUAL_SESSION_TTL_MS => {
                    domain::MAX_VIRTUAL_SESSION_TTL_MS
                }
                _ => self.lease_ms,
            };
            // Best-effort lease renewal; tool execution continues even if ticket state changed concurrently.
            let _ = repo::renew_lease(conn, workspace_id, &tid, agent_id, now, renew_ttl);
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

                let knl_json =
                    serde_json::to_string(&normalized_refs).unwrap_or_else(|_| "[]".to_string());
                let scope_paths = domain::scope_paths_from_manifest(&targets);
                let files_json =
                    serde_json::to_string(&targets).unwrap_or_else(|_| "[]".to_string());

                let t = repo::create_ticket_with_manifest(
                    conn,
                    workspace_id,
                    &title,
                    &desc,
                    ticket_type,
                    &files_json,
                    &knl_json,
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
                }))
            }
            "ticket.claim" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;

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

                match repo::try_claim_with_session(
                    conn,
                    workspace_id,
                    &tid,
                    agent_id,
                    session_id,
                    now,
                    self.lease_ms,
                )
                .map_err(|e| match e {
                    TicketError::Duplicate(msg) => ToolFailure::new("lock_conflict", msg),
                    other => fail(other),
                })? {
                    Some(t) => {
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
            "ticket.update" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let to = arg("state")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "state is required"))?;
                let state = domain::TicketState::parse(&to)
                    .ok_or_else(|| ToolFailure::new("invalid_params", "unknown state"))?;
                let reason = arg("reason").unwrap_or_default();

                if state == domain::TicketState::Claimed {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        "use ticket.claim to claim a ticket",
                    ));
                }
                if let Some(existing) = repo::get_ticket(conn, workspace_id, &tid).map_err(fail)? {
                    if existing.state == "requested" {
                        return Err(ToolFailure::new(
                            "request_review_pending",
                            "requested tickets cannot be transitioned via ticket.update; use ticket.approve_request or ticket.reject_request",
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
                                format!(
                                    "ticket '{tid}' is reserved for creator session '{creator_sid}'"
                                ),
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
                    let stale =
                        repo::commit_stale_check(conn, workspace_id, &tid, &[]).map_err(fail)?;
                    // explicit base_versions are validated below when provided.
                    let bases: Vec<(String, i64)> = args
                        .get("base_versions")
                        .and_then(|v| v.as_object())
                        .map(|m| {
                            m.iter()
                                .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                                .collect()
                        })
                        .unwrap_or_default();
                    let stale = if bases.is_empty() && !args.get("base_versions").is_some() {
                        stale // without base_versions → use baseline refs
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
                    && let Err(e) = mcp_studio_storage::profile::record_workspace_audit_change(
                        conn,
                        workspace_id,
                        now,
                    )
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
                    "files": repo::parse_ticket_files(&plan.files_json),
                    "knowledge_refs": serde_json::from_str::<Value>(&plan.knowledge_refs_json).unwrap_or(json!([])),
                    "contracts": contracts.iter().map(|c| json!({
                        "symbol": c.symbol, "kind": c.kind,
                        "signature": serde_json::from_str::<Value>(&c.signature_json).unwrap_or(json!({})),
                        "version": c.version,
                    })).collect::<Vec<_>>(),
                    "notes": notes.iter().map(operator_note_json).collect::<Vec<_>>(),
                    "acked_notices": acked,
                    "acked_operator_notes": acked_notes,
                }))
            }
            "ticket.check" => {
                // the session/agent's pending notices + their tickets' reference staleness
                // + optional structured compiler/linter diagnostics (`T-15.4` / `D37`).
                let all_tickets = repo::list_tickets(conn, workspace_id, None).map_err(fail)?;
                let owned_tickets: Vec<repo::Ticket> = all_tickets
                    .into_iter()
                    .filter(|t| ticket_owned_by(t, agent_id, session_id))
                    .collect();
                let owned: Vec<String> = owned_tickets.iter().map(|t| t.id.clone()).collect();
                let notices = repo::pending_notices(conn, workspace_id, &owned).map_err(fail)?;
                let mut stale = Vec::new();
                for t in &owned {
                    stale.extend(
                        repo::commit_stale_check(conn, workspace_id, t, &[]).map_err(fail)?,
                    );
                }

                let run_check = args
                    .get("run_check")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let checker_hint = arg("checker");
                let raw_output = arg("raw_output");

                if run_check || checker_hint.is_some() || raw_output.is_some() {
                    let ws = mcp_studio_storage::workspaces::get(conn, workspace_id)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                        .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
                    let proj_dir = PathBuf::from(&ws.project_dir);

                    let (detected_tool, raw_text) = if let Some(raw) = raw_output {
                        let (label, _) = crate::diagnostics_parser::parse_auto(
                            checker_hint.as_deref(),
                            &raw,
                            &proj_dir,
                        );
                        (label.to_string(), raw)
                    } else {
                        if ws.project_dir.trim().is_empty() {
                            return Err(ToolFailure::new(
                                "invalid_params",
                                "workspace project_dir is not configured",
                            ));
                        }
                        let (tool_label, output) =
                            crate::diagnostics_parser::run_workspace_checker(
                                &proj_dir,
                                checker_hint.as_deref(),
                            )
                            .map_err(|e| ToolFailure::new("checker_failed", e))?;
                        (tool_label.to_string(), output)
                    };

                    let (parsed_tool, mut diags) = crate::diagnostics_parser::parse_auto(
                        Some(detected_tool.as_str()),
                        &raw_text,
                        &proj_dir,
                    );
                    let effective_tool = if parsed_tool == "auto" {
                        detected_tool
                    } else {
                        parsed_tool.to_string()
                    };

                    // Optional path filter (explicit `paths` array or `scope_to_ticket: true`)
                    let mut path_filter: std::collections::HashSet<String> = args
                        .get("paths")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .map(|p| {
                                    crate::diagnostics_parser::normalize_diag_path(p, &proj_dir)
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    if args
                        .get("scope_to_ticket")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        for t in &owned_tickets {
                            for ft in repo::parse_ticket_files(&t.files_json) {
                                path_filter.insert(crate::diagnostics_parser::normalize_diag_path(
                                    &ft.path, &proj_dir,
                                ));
                            }
                        }
                    }

                    if !path_filter.is_empty() {
                        diags.retain(|d| path_filter.contains(&d.file));
                    }

                    crate::diagnostics_parser::enrich_diagnostics_with_symbols(
                        conn,
                        workspace_id,
                        &proj_dir,
                        &mut diags,
                    );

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

                    Ok(json!({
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
                    }))
                } else {
                    Ok(
                        json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>(), "stale": stale }),
                    )
                }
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

    async fn handle_job_wait(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let jid = args
            .get("job_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
        let max_wait_ms = args.get("max_wait_ms").and_then(|v| v.as_u64());
        let (snap, heartbeat) = self
            .jobs
            .wait(workspace_id, jid, max_wait_ms)
            .await
            .map_err(map_job_err)?;
        Ok(job_snapshot_json(&snap, heartbeat))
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

impl ToolRuntime {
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
            let _ = ve.discard_buffer(workspace_id, tid);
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

    fn handle_buffer_open(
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
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let raw_rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let norm_path = domain::normalize_manifest_path(raw_rel_path)
            .map_err(|e| ToolFailure::new("invalid_params", e.to_string()))?;
        let owner = args
            .get("owner")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(agent_id);
        let lock_symbol = args
            .get("symbol")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let expires_in_ms = args
            .get("expires_in_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(domain::DEFAULT_VIRTUAL_SESSION_TTL_MS);
        if expires_in_ms <= 0 || expires_in_ms > domain::MAX_VIRTUAL_SESSION_TTL_MS {
            return Err(ToolFailure::new(
                "invalid_params",
                format!(
                    "expires_in_ms must be in 1..={} ms (max 30 minutes)",
                    domain::MAX_VIRTUAL_SESSION_TTL_MS
                ),
            ));
        }
        let base_versions: Vec<(String, i64)> = args
            .get("base_versions")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                    .collect()
            })
            .unwrap_or_default();

        let (proj_dir, restored, matching_targets) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            if crate::virtual_editor::is_knowledges_path_in(&norm_path, &ws.knowledge_dir) {
                let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!(
                        "virtual:write cannot touch {kdir}/; use knowledge.list / knowledge.read / knowledge.write instead"
                    ),
                ));
            }
            let dir = PathBuf::from(&ws.project_dir);
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            let enforce_trusted = !self.trusted_dir_projects.is_empty();
            mcp_studio_core::policy::resolve_safe_path(
                &dir,
                &norm_path,
                &ignored,
                enforce_trusted,
                &self.trusted_dir_projects,
            )
            .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

            let mut ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;

            if let Some(ref creator_sid) = ticket.created_by_session_id
                && session_id != Some(creator_sid.as_str())
            {
                return Err(ToolFailure::new(
                    "creator_ownership_locked",
                    format!("ticket '{tid}' is reserved for creator session '{creator_sid}'"),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{tid}' is not owned by this session/agent"),
                ));
            }

            let mut restored_children = Vec::new();
            if ticket.state == "pending" {
                let (resumed, restored) = repo::resume_pending_ticket_with_session(
                    conn.conn(),
                    workspace_id,
                    tid,
                    agent_id,
                    session_id,
                    expires_in_ms,
                    now,
                )
                .map_err(fail)?;
                ticket = resumed;
                restored_children = restored;
            }
            let st = domain::TicketState::parse(&ticket.state)
                .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
            if !st.allows_work() {
                return Err(ToolFailure::new(
                    "invalid_state",
                    format!(
                        "ticket state '{}' does not allow virtual edits",
                        ticket.state
                    ),
                ));
            }

            // Resolve manifest `FileTarget`s (with backward-compatible fallback to `scope_json`).
            let manifest_targets = resolve_effective_file_targets(&ticket, args);
            if manifest_targets.is_empty() {
                return Err(ToolFailure::new(
                    "scope_denied",
                    "empty scope/files is rejected for virtual:write sessions",
                ));
            }

            let mut matched: Vec<domain::FileTarget> = manifest_targets
                .iter()
                .filter(|t| path_in_scope(&norm_path, std::slice::from_ref(&t.path)))
                .cloned()
                .map(|mut t| {
                    t.path = norm_path.clone();
                    t
                })
                .collect();
            if matched.is_empty() {
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!("path '{norm_path}' is outside the ticket files manifest"),
                ));
            }
            if !lock_symbol.is_empty()
                && matched.iter().all(|t| t.symbol.is_some())
                && !matched
                    .iter()
                    .any(|t| t.symbol.as_deref() == Some(lock_symbol))
            {
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!(
                        "symbol '{lock_symbol}' on '{norm_path}' is outside the ticket files manifest"
                    ),
                ));
            }

            // Verify/acquire locks in `ticket_locks` consistent with manifest targets (T-9.5 / T-11.3).
            for target in &matched {
                let sym = target.symbol.as_deref().unwrap_or(lock_symbol);
                ensure_ticket_lock(conn.conn(), workspace_id, tid, &norm_path, sym)?;
            }
            if !lock_symbol.is_empty() && matched.iter().any(|t| t.symbol.is_none()) {
                // Keep whole-file lock while permitting symbol-targeted open.
                matched.retain(|t| t.symbol.is_none());
            }

            // Set bounded virtual session expiry (`<= 180_000 ms`), bind session_id, & move to `in_progress`.
            conn.conn()
                .execute(
                    "UPDATE tickets SET claim_expires_at = ?1, mcp_session_id = COALESCE(?2, mcp_session_id),
                         state = CASE WHEN state = 'claimed' THEN 'in_progress' ELSE state END, updated_at = ?3
                     WHERE workspace_id = ?4 AND id = ?5",
                    params![now + expires_in_ms, session_id, now, workspace_id, tid],
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;

            (dir, restored_children, matched)
        };

        let create = args.get("create").and_then(|v| v.as_bool());
        let info = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.unfreeze_ticket(workspace_id, tid);
            let _ = &base_versions; // validated against contract versions on commit
            ve.open_buffer(
                workspace_id,
                &proj_dir,
                tid,
                owner,
                &norm_path,
                &matching_targets,
                create,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        };

        Ok(json!({
            "ticket_id": info.ticket_id,
            "path": info.path,
            "owner": info.owner,
            "op": info.op.as_str(),
            "created": info.created,
            "staged_delete": info.staged_delete,
            "expires_at_ms": now + expires_in_ms,
            "restored_children": restored,
        }))
    }

    #[allow(clippy::too_many_arguments)] // internal guard for virtual editor operations
    fn verify_active_virtual_ticket(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        rel_path: &str,
        lock_symbol: &str,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let expired_now = {
            let conn = mcp_studio_core::lock(&self.db);
            let ticket = repo::get_ticket(conn.conn(), workspace_id, ticket_id)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            if ticket.state == "pending" {
                return Err(ToolFailure::new(
                    "ticket_pending",
                    format!(
                        "ticket '{ticket_id}' is pending ({}); resume with buffer.open first",
                        ticket.pending_reason
                    ),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{ticket_id}' is not owned by this session/agent"),
                ));
            }
            if let Some(exp) = ticket.claim_expires_at
                && exp <= now
            {
                // Expire immediately to `pending` + cascade to references/dependents.
                repo::expire_virtual_session_to_pending(conn.conn(), workspace_id, ticket_id, now)
                    .map_err(fail)?;
                true
            } else {
                let st = domain::TicketState::parse(&ticket.state)
                    .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
                if !st.allows_work() {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        format!(
                            "ticket state '{}' does not allow virtual edits",
                            ticket.state
                        ),
                    ));
                }
                verify_ticket_holds_lock(
                    conn.conn(),
                    workspace_id,
                    ticket_id,
                    rel_path,
                    lock_symbol,
                )?;
                // AUD-17: auto-renew active virtual session lease so long edits don't auto-freeze.
                if let Some(exp) = ticket.claim_expires_at {
                    let target_exp = now.saturating_add(domain::DEFAULT_VIRTUAL_SESSION_TTL_MS);
                    if target_exp > exp {
                        conn.conn()
                            .execute(
                                "UPDATE tickets SET claim_expires_at = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                                params![target_exp, now, workspace_id, ticket_id],
                            )
                            .map_err(|e| {
                                ToolFailure::new(
                                    "db_error",
                                    format!("failed to renew virtual session lease: {e}"),
                                )
                            })?;
                    }
                }
                false
            }
        };

        if expired_now {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, ticket_id);
            return Err(ToolFailure::new(
                "ticket_pending",
                format!("virtual session for ticket '{ticket_id}' expired and moved to pending"),
            ));
        }
        Ok(())
    }

    fn handle_buffer_patch(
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
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let unit = args.get("unit").and_then(|v| v.as_str()).unwrap_or("");
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "replacement is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());
        let expected_hash = args.get("expected_hash").and_then(|v| v.as_str());
        let target_snippet = args.get("target").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            unit,
            now,
        )?;

        let out = if let Some(target) = target_snippet {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.patch_buffer_snippet(
                workspace_id,
                tid,
                branch,
                rel_path,
                unit,
                target,
                replacement,
                expected_hash,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        } else {
            let start = args.get("start").and_then(|v| v.as_u64()).ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "either 'target' snippet or 'start'+'end' byte offsets are required",
                )
            })? as usize;
            let end =
                args.get("end").and_then(|v| v.as_u64()).ok_or_else(|| {
                    ToolFailure::new("invalid_params", "end byte offset is required")
                })? as usize;
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.patch_buffer(
                workspace_id,
                tid,
                branch,
                rel_path,
                unit,
                start,
                end,
                replacement,
                expected_hash,
                now,
            )
            .map_err(|e| ToolFailure::new("buffer_error", e))?
        };
        self.record_ws_metric(workspace_id, |m| {
            m.patch_ops = m.patch_ops.saturating_add(1);
            m.total_patch_bytes = m.total_patch_bytes.saturating_add(out.patch_bytes as u64);
            m.total_target_file_bytes = m
                .total_target_file_bytes
                .saturating_add(out.target_bytes as u64);
        });
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    fn handle_buffer_preview(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        _now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("full");
        let content = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            if mode.eq_ignore_ascii_case("skeleton") {
                ve.preview_buffer_skeleton(workspace_id, tid, branch, rel_path)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?
            } else {
                ve.preview_buffer(workspace_id, tid, branch, rel_path)
                    .map_err(|e| ToolFailure::new("buffer_error", e))?
            }
        };
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "mode": mode,
            "content": content,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    fn handle_buffer_branch(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let branch = args
            .get("branch")
            .or_else(|| args.get("name"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "branch is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        {
            let conn = mcp_studio_core::lock(&self.db);
            let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            if ticket.state == "pending" {
                return Err(ToolFailure::new(
                    "ticket_pending",
                    format!(
                        "ticket '{tid}' is pending ({}); resume with buffer.open first",
                        ticket.pending_reason
                    ),
                ));
            }
            if !ticket_owned_by(&ticket, agent_id, session_id) {
                return Err(ToolFailure::new(
                    "ticket_not_owned",
                    format!("ticket '{tid}' is not owned by this session/agent"),
                ));
            }
            let st = domain::TicketState::parse(&ticket.state)
                .ok_or_else(|| ToolFailure::new("invalid_state", "unknown ticket state"))?;
            if !st.allows_work() {
                return Err(ToolFailure::new(
                    "invalid_state",
                    format!(
                        "ticket state '{}' does not allow virtual branching",
                        ticket.state
                    ),
                ));
            }
        }

        match tool {
            "buffer.branch" => {
                let (branch_name, path) = {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.create_branch(workspace_id, tid, rel_path, branch, now)
                        .map_err(|e| ToolFailure::new("branch_error", e))?
                };
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch_name,
                    "path": path,
                    "created": true,
                }))
            }
            "buffer.branch_drop" => {
                {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.drop_branch(workspace_id, tid, rel_path, branch)
                        .map_err(|e| ToolFailure::new("branch_error", e))?;
                }
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch.trim(),
                    "dropped": true,
                }))
            }
            "buffer.branch_promote" => {
                let (path, edit_count) = {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.promote_branch(workspace_id, tid, rel_path, branch, now)
                        .map_err(|e| ToolFailure::new("branch_error", e))?
                };
                Ok(json!({
                    "ticket_id": tid,
                    "branch": branch.trim(),
                    "path": path,
                    "edit_count": edit_count,
                    "promoted": true,
                }))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown branch tool")),
        }
    }

    fn handle_buffer_provenance(
        &self,
        workspace_id: &str,
        agent_id: &str,
        _session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("list");

        if action.eq_ignore_ascii_case("revert") {
            let edit_id = args
                .get("edit_id")
                .or_else(|| args.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", "edit_id is required for revert")
                })?;
            let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);

            let (proj_dir, knowledge_dir, entry) = {
                let conn = mcp_studio_core::lock(&self.db);
                let dir = workspace_project_dir(conn.conn(), workspace_id).ok_or_else(|| {
                    ToolFailure::new("invalid_params", "workspace project_dir is not configured")
                })?;
                let kdir = workspace_knowledge_dir(conn.conn(), workspace_id);
                let rec = mcp_studio_storage::edit_provenance::get_entry(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "provenance entry not found"))?;
                if rec.reverted_at.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        format!("provenance entry {edit_id} was already reverted"),
                    ));
                }
                (dir, kdir, rec)
            };

            if crate::virtual_editor::is_knowledges_path_in(&entry.path, &knowledge_dir) {
                return Err(ToolFailure::new(
                    "revert_failed",
                    format!("cannot revert {knowledge_dir}/ files via virtual:write"),
                ));
            }

            let (new_hash, unified_diff, revert_op) =
                crate::virtual_editor::revert_provenance_entry(&proj_dir, &entry, force)
                    .map_err(|e| ToolFailure::new("revert_failed", e))?;

            let revert_prov_id = {
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::edit_provenance::mark_reverted(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to mark edit provenance reverted: {e}"),
                    )
                })?;
                let rev_id = mcp_studio_storage::edit_provenance::record_entry(
                    conn.conn(),
                    workspace_id,
                    &entry.ticket_id,
                    agent_id,
                    &entry.path,
                    "reverted",
                    &entry.after_hash,
                    &new_hash,
                    "",
                    &unified_diff,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to record revert edit provenance: {e}"),
                    )
                })?;
                let abs = proj_dir.join(&entry.path);
                if abs.exists() {
                    match std::fs::read_to_string(&abs) {
                        Ok(content) => {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                &entry.path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after edit.revert",
                                        "workspace_id": workspace_id,
                                        "path": entry.path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        Err(e) => {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to read reverted file for symbol reindex",
                                    "workspace_id": workspace_id,
                                    "path": entry.path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                } else if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                    conn.conn(),
                    workspace_id,
                    &entry.path,
                ) {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "failed to remove deleted file from symbol index after edit.revert",
                            "workspace_id": workspace_id,
                            "path": entry.path,
                            "error": e.to_string(),
                        })
                    );
                }
                Some(rev_id)
            };

            return Ok(json!({
                "reverted": true,
                "edit_id": edit_id,
                "revert_provenance_id": revert_prov_id,
                "path": entry.path,
                "ticket_id": entry.ticket_id,
                "op": revert_op,
                "new_hash": new_hash,
                "unified_diff": unified_diff,
            }));
        }

        let path_filter = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_filter = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(25);

        let entries = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::edit_provenance::list_provenance(
                conn.conn(),
                workspace_id,
                path_filter,
                ticket_filter,
                limit,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let items: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "ticket_id": e.ticket_id,
                    "agent_id": e.agent_id,
                    "path": e.path,
                    "op": e.op,
                    "before_hash": e.before_hash,
                    "after_hash": e.after_hash,
                    "unified_diff": e.unified_diff,
                    "created_at": e.created_at,
                    "reverted_at": e.reverted_at,
                })
            })
            .collect();

        Ok(json!({
            "entries": items,
            "total": items.len(),
        }))
    }

    fn handle_buffer_discard(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        _now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.discard_buffer(workspace_id, tid)
                .map_err(|e| ToolFailure::new("buffer_error", e))?;
        }
        let released = {
            let conn = mcp_studio_core::lock(&self.db);
            repo::release_ticket_locks(conn.conn(), workspace_id, tid).map_err(fail)?
        };
        Ok(json!({ "ticket_id": tid, "discarded": true, "locks_released": released }))
    }

    fn preview_workspace_symbol_rename(
        &self,
        workspace_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let old_name = args
            .get("old_name")
            .or_else(|| args.get("symbol"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
        let new_name = args
            .get("new_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
        if old_name == new_name {
            return Err(ToolFailure::new(
                "invalid_params",
                "new_name must differ from old_name",
            ));
        }
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, ignored) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            (PathBuf::from(&ws.project_dir), ignored)
        };
        self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;

        let (defs, refs, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let defs = mcp_studio_storage::symbol_index::find_definitions(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let refs = mcp_studio_storage::symbol_index::find_references(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }
            (defs, refs, mpaths)
        };

        let mut affected_set: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for d in &defs {
            affected_set.insert(d.path.clone());
        }
        for r in &refs {
            affected_set.insert(r.path.clone());
        }

        let affected_files: Vec<String> = affected_set.into_iter().collect();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        for p in &affected_files {
            if manifest_paths.contains(p) {
                in_manifest_files.push(p.clone());
            } else {
                out_of_manifest_files.push(p.clone());
            }
        }
        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        let defs_json: Vec<Value> = defs
            .iter()
            .map(|d| {
                json!({
                    "path": d.path,
                    "language": d.language,
                    "name": d.name,
                    "kind": d.kind,
                    "public": d.is_public,
                    "start_line": d.start_line,
                    "end_line": d.end_line,
                    "in_manifest": manifest_paths.contains(&d.path),
                })
            })
            .collect();
        let refs_json: Vec<Value> = refs
            .iter()
            .map(|r| {
                json!({
                    "path": r.path,
                    "name": r.symbol_name,
                    "line": r.line,
                    "column": r.column,
                    "start_byte": r.start_byte,
                    "end_byte": r.end_byte,
                    "in_manifest": manifest_paths.contains(&r.path),
                })
            })
            .collect();

        let total_occurrences = defs_json.len() + refs_json.len();
        let safe_single_file = out_of_manifest_files.is_empty() && affected_files.len() <= 1;

        Ok(json!({
            "preview": true,
            "old_name": old_name,
            "new_name": new_name,
            "ticket_id": ticket_id_opt,
            "definitions": defs_json,
            "references": refs_json,
            "total_occurrences": total_occurrences,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "safe_single_file": safe_single_file,
        }))
    }

    fn handle_symbol_op(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        if tool == "symbol.rename"
            && args
                .get("preview")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            return self.preview_workspace_symbol_rename(workspace_id, args, now);
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;

        let (lock_sym, op) = match tool {
            "symbol.replace" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let content = args
                    .get("content")
                    .or_else(|| args.get("new_content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Replace {
                        symbol: sym.to_string(),
                        new_content: content.to_string(),
                    },
                )
            }
            "symbol.insert" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let pos_str = args
                    .get("position")
                    .and_then(|v| v.as_str())
                    .unwrap_or("after");
                let position = match pos_str {
                    "before" => mcp_studio_core::editor::symbol::InsertPosition::Before,
                    "after" => mcp_studio_core::editor::symbol::InsertPosition::After,
                    _ => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            "position must be 'before' or 'after'",
                        ));
                    }
                };
                let text = args
                    .get("text")
                    .or_else(|| args.get("content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "text is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Insert {
                        symbol: sym.to_string(),
                        position,
                        text: text.to_string(),
                    },
                )
            }
            "symbol.rename" => {
                let old_name = args
                    .get("old_name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
                let new_name = args
                    .get("new_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
                (
                    old_name.to_string(),
                    crate::virtual_editor::SymbolOp::Rename {
                        old_name: old_name.to_string(),
                        new_name: new_name.to_string(),
                    },
                )
            }
            "symbol.delete" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Delete {
                        symbol: sym.to_string(),
                        force,
                    },
                )
            }
            _ => {
                return Err(ToolFailure::new("tool_not_found", "unknown symbol tool"));
            }
        };

        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            &lock_sym,
            now,
        )?;

        let out = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.apply_symbol_op(workspace_id, tid, branch, rel_path, op, now)
                .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
        };
        self.record_ws_metric(workspace_id, |m| {
            m.patch_ops = m.patch_ops.saturating_add(1);
            m.total_patch_bytes = m.total_patch_bytes.saturating_add(out.patch_bytes as u64);
            m.total_target_file_bytes = m
                .total_target_file_bytes
                .saturating_add(out.target_bytes as u64);
        });
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "symbol": lock_sym,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
        });
        if tool == "symbol.rename" {
            let sync_target = {
                let conn = mcp_studio_core::lock(&self.db);
                if let (Ok(Some(ws)), Ok(Some(ticket))) = (
                    mcp_studio_storage::workspaces::get(conn.conn(), workspace_id),
                    repo::get_ticket(conn.conn(), workspace_id, tid),
                ) && !ws.project_dir.trim().is_empty()
                {
                    let ignored: Vec<String> =
                        serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
                    Some((PathBuf::from(&ws.project_dir), ignored, ticket))
                } else {
                    None
                }
            };
            if let Some((proj_dir, ignored, ticket)) = sync_target {
                let _ =
                    self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now);
                let conn = mcp_studio_core::lock(&self.db);
                let manifest_paths: std::collections::BTreeSet<String> =
                    repo::parse_ticket_files(&ticket.files_json)
                        .into_iter()
                        .map(|f| f.path)
                        .collect();
                let mut out_of_manifest: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                if let Ok(refs) = mcp_studio_storage::symbol_index::find_references(
                    conn.conn(),
                    workspace_id,
                    &lock_sym,
                    None,
                ) {
                    for r in refs {
                        if r.path != rel_path && !manifest_paths.contains(&r.path) {
                            out_of_manifest.insert(r.path);
                        }
                    }
                }
                if !out_of_manifest.is_empty()
                    && let Some(obj) = resp.as_object_mut()
                {
                    let files: Vec<String> = out_of_manifest.into_iter().collect();
                    obj.insert(
                        "cross_file_warnings".to_string(),
                        json!({
                            "out_of_manifest_files": files,
                            "message": "Indexed references exist in files outside this ticket's manifest; run symbol.rename(preview=true) to inspect full cross-file impact."
                        }),
                    );
                }
            }
        }
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    /// Declarative tree-sitter AST codemod (`symbol.transform`, `AUD-16`).
    ///
    /// - `preview: true`: dry-run on `path` (or all matching workspace files) with
    ///   `check_syntax_in` preflight and ticket manifest coverage checks.
    /// - `preview: false` (default): writes matched edits into the claimed ticket's
    ///   CoW Virtual Editor buffer (or `branch`), enforcing locks & `D31` bounds.
    fn handle_symbol_transform(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        const DEFAULT_MAX_MATCHES: usize = 128;
        const HARD_MAX_MATCHES: usize = 256;

        let query_src = args
            .get("query")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "query is required"))?;
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "replacement is required"))?;
        let target_capture = args
            .get("target_capture")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let max_matches = args
            .get("max_matches")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, HARD_MAX_MATCHES))
            .unwrap_or(DEFAULT_MAX_MATCHES);
        let preview = args
            .get("preview")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let compiled_where = compile_capture_where_predicates(args.get("where"))?;

        if preview {
            return self.preview_symbol_transform(
                workspace_id,
                args,
                query_src,
                replacement,
                target_capture,
                &compiled_where,
                max_matches,
                now,
            );
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            "",
            now,
        )?;

        let (matches, edit_count, patch_bytes, target_bytes) = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.apply_ast_transform(
                workspace_id,
                tid,
                branch,
                rel_path,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(&compiled_where, caps),
                max_matches,
                now,
            )
            .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
        };

        if !matches.is_empty() {
            self.record_ws_metric(workspace_id, |m| {
                m.patch_ops = m.patch_ops.saturating_add(1);
                m.total_patch_bytes = m.total_patch_bytes.saturating_add(patch_bytes as u64);
                m.total_target_file_bytes = m
                    .total_target_file_bytes
                    .saturating_add(target_bytes as u64);
            });
        }

        let matches_json: Vec<Value> = matches
            .iter()
            .map(|m| {
                json!({
                    "start_line": m.start_line,
                    "end_line": m.end_line,
                    "start_byte": m.start_byte,
                    "end_byte": m.end_byte,
                    "original": m.original,
                    "replacement": m.replacement,
                    "captures": m.captures,
                })
            })
            .collect();

        let mut resp = json!({
            "preview": false,
            "ticket_id": tid,
            "path": rel_path,
            "match_count": matches_json.len(),
            "edit_count": edit_count,
            "patch_bytes": patch_bytes,
            "matches": matches_json,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    fn preview_symbol_transform(
        &self,
        workspace_id: &str,
        args: &Value,
        query_src: &str,
        replacement: &str,
        target_capture: Option<&str>,
        compiled_where: &[(String, CompiledBatchPred)],
        max_matches: usize,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let lang_filter =
            match args
                .get("language")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(mcp_studio_ast_engine::AstLanguage::parse(raw).ok_or_else(
                    || ToolFailure::new("invalid_params", format!("unsupported language '{raw}'")),
                )?),
                None => None,
            };
        let path_prefix = args
            .get("path_prefix")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, candidate_paths, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            let proj_dir = PathBuf::from(&ws.project_dir);

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }

            let paths: Vec<String> = if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
                vec![p.to_string()]
            } else {
                drop(conn);
                self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;
                let conn = mcp_studio_core::lock(&self.db);
                let mut stmt = conn
                    .conn()
                    .prepare(
                        "SELECT path FROM workspace_symbol_index_files WHERE workspace_id = ?1 ORDER BY path ASC",
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rows = stmt
                    .query_map(params![workspace_id], |r| r.get::<_, String>(0))
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let mut collected = Vec::new();
                for r in rows {
                    let p = r.map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    if let Some(pref) = path_prefix
                        && !p.starts_with(pref)
                    {
                        continue;
                    }
                    if let Some(want_lang) = lang_filter
                        && mcp_studio_ast_engine::AstLanguage::from_path(&p) != Some(want_lang)
                    {
                        continue;
                    }
                    collected.push(p);
                }
                collected
            };
            (proj_dir, paths, mpaths)
        };

        let mut files_json = Vec::new();
        let mut affected_files = Vec::new();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        let mut total_matches = 0usize;

        for rel_path in &candidate_paths {
            let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(rel_path) else {
                if rel_path_opt.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("unsupported AST language for '{rel_path}'"),
                    ));
                }
                continue;
            };
            let abs = proj_dir.join(rel_path);
            let Ok(src) = std::fs::read_to_string(&abs) else {
                if rel_path_opt.is_some() {
                    return Err(ToolFailure::new(
                        "not_found",
                        format!("cannot read file '{rel_path}'"),
                    ));
                }
                continue;
            };
            let matches = match mcp_studio_ast_engine::ast_transform_in(
                &src,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(compiled_where, caps),
                max_matches,
                lang,
            ) {
                Ok(m) => m,
                Err(e) => {
                    // Single-file or explicit language filter: propagate query error directly.
                    if rel_path_opt.is_some() || lang_filter.is_some() {
                        return Err(ToolFailure::new("ast_error", e.to_string()));
                    }
                    // Multi-language workspace scan: skip grammars where the S-expression node kind doesn't exist.
                    continue;
                }
            };
            if matches.is_empty() && rel_path_opt.is_none() {
                continue;
            }

            let mut preview_src = src.clone();
            let mut rev = matches.clone();
            rev.sort_by_key(|m| std::cmp::Reverse(m.start_byte));
            for m in &rev {
                preview_src.replace_range(m.start_byte..m.end_byte, &m.replacement);
            }
            let preflight_err = mcp_studio_ast_engine::check_syntax_in(&preview_src, lang)
                .err()
                .map(|e| e.to_string());

            let in_manifest = manifest_paths.contains(rel_path);
            if !matches.is_empty() {
                affected_files.push(rel_path.clone());
                if in_manifest {
                    in_manifest_files.push(rel_path.clone());
                } else {
                    out_of_manifest_files.push(rel_path.clone());
                }
                total_matches += matches.len();
            }

            let m_json: Vec<Value> = matches
                .iter()
                .map(|m| {
                    json!({
                        "start_line": m.start_line,
                        "end_line": m.end_line,
                        "start_byte": m.start_byte,
                        "end_byte": m.end_byte,
                        "original": m.original,
                        "replacement": m.replacement,
                        "captures": m.captures,
                    })
                })
                .collect();

            files_json.push(json!({
                "path": rel_path,
                "language": lang.as_str(),
                "match_count": m_json.len(),
                "in_manifest": in_manifest,
                "preflight_ok": preflight_err.is_none(),
                "preflight_error": preflight_err,
                "matches": m_json,
            }));
        }

        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        Ok(json!({
            "preview": true,
            "ticket_id": ticket_id_opt,
            "files_scanned": candidate_paths.len(),
            "total_matches": total_matches,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "files": files_json,
        }))
    }

    /// Non-blocking 3-phase workspace symbol index sync (AUD-17):
    /// 1. Brief DB read of indexed mtimes,
    /// 2. Disk walk + tree-sitter parsing completely outside the global DB mutex,
    /// 3. Brief atomic DB write of the computed delta.
    fn sync_workspace_index_nonblocking(
        &self,
        workspace_id: &str,
        proj_dir: &std::path::Path,
        ignored: &[String],
        now: i64,
    ) -> Result<mcp_studio_storage::symbol_index::IndexSyncStats, ToolFailure> {
        let existing_mtimes = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::symbol_index::list_indexed_mtimes(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let delta = mcp_studio_storage::symbol_index::prepare_workspace_index_delta(
            proj_dir,
            ignored,
            &existing_mtimes,
        );
        let conn = mcp_studio_core::lock(&self.db);
        mcp_studio_storage::symbol_index::apply_workspace_index_delta(
            conn.conn(),
            workspace_id,
            &delta,
            now,
        )
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))
    }

    fn workspace_project_dir_and_exclusions(
        &self,
        workspace_id: &str,
        respect_gitignore: bool,
    ) -> Result<(PathBuf, Vec<String>), ToolFailure> {
        let (proj_dir, ignored) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            (PathBuf::from(&ws.project_dir), ignored)
        };
        let exclusions = mcp_studio_core::policy::effective_read_exclusions(
            &proj_dir,
            &ignored,
            respect_gitignore,
        );
        Ok((proj_dir, exclusions))
    }

    /// Read-only workspace file reader supporting `full`, `range` (1-based lines), and
    /// `chunk` (streamable UTF-8 byte cursor) modes with read exclusions (AUD-17).
    fn handle_file_read(&self, workspace_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        const DEFAULT_MAX_BYTES: usize = 65_536;
        const HARD_MAX_BYTES: usize = 262_144;
        const DEFAULT_CHUNK_BYTES: usize = 16_384;
        const HARD_MAX_CHUNK_BYTES: usize = 131_072;

        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if args.get("start_line").is_some() || args.get("end_line").is_some() {
                    "range"
                } else if args.get("cursor").is_some() || args.get("chunk_bytes").is_some() {
                    "chunk"
                } else {
                    "full"
                }
            });

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let abs = mcp_studio_core::policy::resolve_safe_path(
            &proj_dir,
            rel_path,
            &exclusions,
            false,
            &[],
        )
        .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

        if !abs.is_file() {
            return Err(ToolFailure::new(
                "not_found",
                format!("file '{rel_path}' not found"),
            ));
        }
        let bytes = std::fs::read(&abs).map_err(|e| {
            ToolFailure::new("io_error", format!("failed reading '{rel_path}': {e}"))
        })?;
        if bytes.iter().take(8192).any(|&b| b == 0) {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("file '{rel_path}' appears to be binary"),
            ));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            ToolFailure::new(
                "invalid_params",
                format!("file '{rel_path}' is not valid UTF-8"),
            )
        })?;
        let total_bytes = text.len();
        let total_lines = text.lines().count();

        match mode {
            "full" => {
                let max_bytes = args
                    .get("max_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(256, HARD_MAX_BYTES))
                    .unwrap_or(DEFAULT_MAX_BYTES);
                if total_bytes <= max_bytes {
                    Ok(json!({
                        "path": rel_path,
                        "mode": "full",
                        "total_bytes": total_bytes,
                        "total_lines": total_lines,
                        "truncated": false,
                        "content": text,
                    }))
                } else {
                    let mut end = max_bytes.min(total_bytes);
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    Ok(json!({
                        "path": rel_path,
                        "mode": "full",
                        "total_bytes": total_bytes,
                        "total_lines": total_lines,
                        "truncated": true,
                        "next_cursor": end,
                        "content": &text[..end],
                    }))
                }
            }
            "range" => {
                let start_line = args
                    .get("start_line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .max(1) as usize;
                let end_line = args
                    .get("end_line")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).max(start_line))
                    .unwrap_or(start_line.saturating_add(199));
                let lines: Vec<&str> = text.lines().collect();
                let start_idx = start_line.saturating_sub(1).min(lines.len());
                let end_idx = end_line.min(lines.len());
                let slice = if start_idx < end_idx {
                    lines[start_idx..end_idx].join(
                        "
",
                    )
                } else {
                    String::new()
                };
                Ok(json!({
                    "path": rel_path,
                    "mode": "range",
                    "start_line": start_line,
                    "end_line": end_idx,
                    "total_lines": total_lines,
                    "total_bytes": total_bytes,
                    "has_more": end_idx < lines.len(),
                    "content": slice,
                }))
            }
            "chunk" => {
                let raw_cursor = args.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let chunk_bytes = args
                    .get("chunk_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(256, HARD_MAX_CHUNK_BYTES))
                    .unwrap_or(DEFAULT_CHUNK_BYTES);
                let mut start = raw_cursor.min(total_bytes);
                while start < total_bytes && !text.is_char_boundary(start) {
                    start += 1;
                }
                let mut end = start.saturating_add(chunk_bytes).min(total_bytes);
                while end > start && !text.is_char_boundary(end) {
                    end -= 1;
                }
                let has_more = end < total_bytes;
                Ok(json!({
                    "path": rel_path,
                    "mode": "chunk",
                    "cursor": start,
                    "next_cursor": if has_more { json!(end) } else { Value::Null },
                    "chunk_bytes": end.saturating_sub(start),
                    "total_bytes": total_bytes,
                    "total_lines": total_lines,
                    "has_more": has_more,
                    "content": &text[start..end],
                }))
            }
            other => Err(ToolFailure::new(
                "invalid_params",
                format!("unsupported mode '{other}'; expected 'full', 'range', or 'chunk'"),
            )),
        }
    }

    /// Read-only workspace directory lister enforcing read exclusions & `.gitignore` (AUD-17).
    fn handle_file_list(&self, workspace_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        let rel_dir_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".");
        let recursive = args
            .get("recursive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let max_depth = args
            .get("max_depth")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 20))
            .unwrap_or(6);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 2_000))
            .unwrap_or(200);
        let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let include_dirs = args
            .get("include_dirs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let glob_filter = args
            .get("glob")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let start_dir = if let Some(rel) = rel_dir_opt {
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel, &exclusions, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?
        } else {
            proj_dir.clone()
        };
        if !start_dir.is_dir() {
            return Err(ToolFailure::new("not_found", "target directory not found"));
        }

        let canon_root = std::fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
        let mut collected: Vec<(String, &'static str, u64)> = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir, 0)];
        const HARD_SCAN_CAP: usize = 20_000;

        while let Some((cur, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur) else {
                continue;
            };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                if collected.len() >= HARD_SCAN_CAP {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == ".git" {
                    continue;
                }
                let rel = path
                    .strip_prefix(&canon_root)
                    .or_else(|_| path.strip_prefix(&proj_dir))
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if rel.is_empty() || mcp_studio_core::policy::is_ignored(&rel, &exclusions) {
                    continue;
                }
                let matches_glob = match glob_filter {
                    Some(g) => {
                        let g_clean = g.trim_start_matches('*');
                        rel.contains(g_clean) || rel.ends_with(g_clean)
                    }
                    None => true,
                };
                if ft.is_dir() {
                    if include_dirs && matches_glob {
                        collected.push((rel, "dir", 0));
                    }
                    if recursive && depth + 1 < max_depth {
                        stack.push((path, depth + 1));
                    }
                } else if ft.is_file() && matches_glob {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    collected.push((rel, "file", size));
                }
            }
        }
        collected.sort_by(|a, b| a.0.cmp(&b.0));
        let total = collected.len();
        let items: Vec<Value> = collected
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(path, kind, size)| json!({ "path": path, "kind": kind, "size_bytes": size }))
            .collect();
        let has_more = offset.saturating_add(items.len()) < total;

        Ok(json!({
            "root": rel_dir_opt.unwrap_or("."),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "exclusions_applied": exclusions,
            "entries": items,
        }))
    }

    /// Read-only workspace text/regex search enforcing read exclusions & `.gitignore` (AUD-17).
    fn handle_code_grep(&self, workspace_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        const MAX_GREP_FILE_BYTES: u64 = 1024 * 1024;
        const HARD_FILES_SCANNED: usize = 5_000;

        let pattern = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "pattern is required"))?;
        let rel_scope = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".");
        let is_regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
        let case_sensitive = args
            .get("case_sensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 500))
            .unwrap_or(100);
        let context_lines = args
            .get("context_lines")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).min(5))
            .unwrap_or(0);
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let compiled_regex = if is_regex {
            let re = regex::RegexBuilder::new(pattern)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| ToolFailure::new("invalid_params", format!("invalid regex: {e}")))?;
            Some(re)
        } else {
            None
        };
        let needle_lower = if !is_regex && !case_sensitive {
            Some(pattern.to_ascii_lowercase())
        } else {
            None
        };

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let start_path = if let Some(rel) = rel_scope {
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel, &exclusions, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?
        } else {
            proj_dir.clone()
        };

        let canon_root = std::fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        if start_path.is_file() {
            let rel = start_path
                .strip_prefix(&canon_root)
                .or_else(|_| start_path.strip_prefix(&proj_dir))
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| rel_scope.unwrap_or("").to_string());
            files.push((rel, start_path));
        } else if start_path.is_dir() {
            let mut stack = vec![start_path];
            while let Some(cur) = stack.pop() {
                if files.len() >= HARD_FILES_SCANNED {
                    break;
                }
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                let mut entries: Vec<_> = rd.flatten().collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == ".git" {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(&canon_root)
                        .or_else(|_| path.strip_prefix(&proj_dir))
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default();
                    if rel.is_empty() || mcp_studio_core::policy::is_ignored(&rel, &exclusions) {
                        continue;
                    }
                    if ft.is_dir() {
                        stack.push(path);
                    } else if ft.is_file() {
                        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        if size <= MAX_GREP_FILE_BYTES {
                            files.push((rel, path));
                        }
                    }
                }
            }
        } else {
            return Err(ToolFailure::new("not_found", "target path not found"));
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut matches = Vec::new();
        let mut truncated = false;
        let mut files_scanned = 0usize;

        'outer: for (rel, abs) in &files {
            files_scanned += 1;
            let Ok(bytes) = std::fs::read(abs) else {
                continue;
            };
            if bytes.iter().take(4096).any(|&b| b == 0) {
                continue;
            }
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let matched = if let Some(ref re) = compiled_regex {
                    re.is_match(line)
                } else if let Some(ref lower) = needle_lower {
                    line.to_ascii_lowercase().contains(lower)
                } else {
                    line.contains(pattern)
                };
                if matched {
                    if matches.len() >= limit {
                        truncated = true;
                        break 'outer;
                    }
                    let mut entry = json!({
                        "path": rel,
                        "line": idx + 1,
                        "text": line,
                    });
                    if context_lines > 0
                        && let Some(obj) = entry.as_object_mut()
                    {
                        let before_start = idx.saturating_sub(context_lines);
                        let after_end = (idx + 1 + context_lines).min(lines.len());
                        obj.insert("before".into(), json!(&lines[before_start..idx]));
                        obj.insert("after".into(), json!(&lines[(idx + 1)..after_end]));
                    }
                    matches.push(entry);
                }
            }
        }

        Ok(json!({
            "pattern": pattern,
            "regex": is_regex,
            "case_sensitive": case_sensitive,
            "files_scanned": files_scanned,
            "total_matches": matches.len(),
            "truncated": truncated,
            "matches": matches,
        }))
    }

    /// Read-only symbol queries (`symbol.list`, `symbol.find`, `symbol.references`) using
    /// `knl-view`-first (`CompositeSymbolSource`) and incremental SQLite `symbol_index`
    /// with `symbol_info_budget` truncation (`T-10.1`, `T-10.4`, `T-15.2`).
    fn handle_symbol_query(
        &self,
        workspace_id: &str,
        tool: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scope_workspace = args
            .get("scope")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("workspace"));

        let (proj_dir, ignored, mode_str) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            (PathBuf::from(&ws.project_dir), ignored, ws.symbol_source)
        };

        let budget = self.symbol_info_budget();
        let now = now_ms();

        // Cross-file workspace index path for `symbol.find` / `symbol.references` when `path` is
        // omitted or `scope == "workspace"`.
        if matches!(tool, "symbol.find" | "symbol.references")
            && (rel_path_opt.is_none() || scope_workspace)
        {
            let name = args
                .get("name")
                .or_else(|| args.get("symbol"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;

            if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
            }

            let sync_stats =
                self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;
            let (sync_stats, defs, refs) = {
                let conn = mcp_studio_core::lock(&self.db);
                let defs = mcp_studio_storage::symbol_index::find_definitions(
                    conn.conn(),
                    workspace_id,
                    name,
                    rel_path_opt,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let refs = if tool == "symbol.references" {
                    mcp_studio_storage::symbol_index::find_references(
                        conn.conn(),
                        workspace_id,
                        name,
                        rel_path_opt,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                } else {
                    Vec::new()
                };
                (sync_stats, defs, refs)
            };

            let index_stats_json = json!({
                "indexed_files": sync_stats.indexed_files,
                "total_symbols": sync_stats.total_symbols,
                "total_references": sync_stats.total_references,
            });

            if tool == "symbol.find" {
                let total = defs.len();
                let mut items = Vec::new();
                let mut used_bytes = 128usize;
                let mut truncated = false;
                let snippet_cap = budget.saturating_sub(320).max(96);
                for d in defs {
                    let snippet = std::fs::read_to_string(proj_dir.join(&d.path))
                        .ok()
                        .and_then(|src| src.get(d.start_byte..d.end_byte).map(str::to_string))
                        .unwrap_or_default();
                    let (bounded_snippet, _) = truncate_utf8_chars(&snippet, snippet_cap);
                    let entry = json!({
                        "path": d.path,
                        "language": d.language,
                        "name": d.name,
                        "kind": d.kind,
                        "public": d.is_public,
                        "start_byte": d.start_byte,
                        "end_byte": d.end_byte,
                        "start_line": d.start_line,
                        "end_line": d.end_line,
                        "contract_hash": d.contract_hash,
                        "source": bounded_snippet,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                return Ok(json!({
                    "found": total > 0,
                    "scope": "workspace",
                    "name": name,
                    "definitions": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "index_stats": index_stats_json,
                    "symbol_info_budget": budget,
                }));
            } else {
                let mut affected_set: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                let defs_json: Vec<Value> = defs
                    .iter()
                    .map(|d| {
                        affected_set.insert(d.path.clone());
                        json!({
                            "path": d.path,
                            "language": d.language,
                            "name": d.name,
                            "kind": d.kind,
                            "public": d.is_public,
                            "start_line": d.start_line,
                            "end_line": d.end_line,
                        })
                    })
                    .collect();
                let total = refs.len();
                let mut items = Vec::new();
                let mut used_bytes = 128usize;
                let mut truncated = false;
                for r in &refs {
                    affected_set.insert(r.path.clone());
                    let entry = json!({
                        "path": r.path,
                        "name": r.symbol_name,
                        "start_byte": r.start_byte,
                        "end_byte": r.end_byte,
                        "line": r.line,
                        "column": r.column,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                let affected_files: Vec<String> = affected_set.into_iter().collect();
                return Ok(json!({
                    "scope": "workspace",
                    "name": name,
                    "definitions": defs_json,
                    "references": items,
                    "affected_files": affected_files,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "index_stats": index_stats_json,
                    "symbol_info_budget": budget,
                }));
            }
        }

        let rel_path =
            rel_path_opt.ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;

        let target_path =
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel_path, &ignored, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

        let source_text = std::fs::read_to_string(&target_path).map_err(|e| {
            ToolFailure::new("io_error", format!("failed to read '{rel_path}': {e}"))
        })?;

        // Keep this file's SQLite symbol index fresh on read queries.
        {
            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&target_path);
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                conn.conn(),
                workspace_id,
                rel_path,
                &source_text,
                mtime,
                now,
            ) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to refresh symbol index on read query",
                        "workspace_id": workspace_id,
                        "path": rel_path,
                        "error": e.to_string(),
                    })
                );
            }
        }

        let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&mode_str).unwrap_or_default();
        let resolver = mcp_studio_ast_engine::CompositeSymbolSource::new(mode, &proj_dir)
            .with_file_path(rel_path);
        let backend = resolver.active_backend_label();

        use mcp_studio_ast_engine::SymbolSource;
        match tool {
            "symbol.list" => {
                let symbols = resolver
                    .list_symbols(&source_text)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let total = symbols.len();
                let mut items = Vec::new();
                let mut used_bytes = 64usize;
                let mut truncated = false;
                for sym in symbols {
                    let entry = json!({
                        "name": sym.name,
                        "kind": sym.kind.as_str(),
                        "public": sym.is_public,
                        "start_byte": sym.range.start_byte,
                        "end_byte": sym.range.end_byte,
                        "start_line": sym.range.start.row + 1,
                        "end_line": sym.range.end.row + 1,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                Ok(json!({
                    "path": rel_path,
                    "backend": backend,
                    "symbols": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "symbol_info_budget": budget,
                }))
            }
            "symbol.find" => {
                let name = args
                    .get("name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let sym = resolver
                    .find_definition(&source_text, name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let graph = resolver
                    .trace_symbol_graph(name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let graph_json = graph.map(|g| {
                    json!({
                        "center": g.center,
                        "server": g.server,
                        "as_of": g.as_of,
                        "inbound_count": g.inbound.len(),
                        "outbound_count": g.outbound.len(),
                        "inbound": g.inbound.into_iter().take(16).map(|e| json!({
                            "id": e.id, "hop": e.hop, "lineage": e.lineage
                        })).collect::<Vec<_>>(),
                        "outbound": g.outbound.into_iter().take(16).map(|e| json!({
                            "id": e.id, "hop": e.hop, "lineage": e.lineage
                        })).collect::<Vec<_>>(),
                    })
                });
                let mut payload = match sym {
                    Some(s) => {
                        let snippet = source_text
                            .get(s.range.start_byte..s.range.end_byte)
                            .unwrap_or("");
                        let snippet_cap = budget.saturating_sub(256).max(128);
                        let (bounded_snippet, snippet_truncated) =
                            truncate_utf8_chars(snippet, snippet_cap);
                        json!({
                            "found": true,
                            "path": rel_path,
                            "backend": backend,
                            "symbol": {
                                "name": s.name,
                                "kind": s.kind.as_str(),
                                "public": s.is_public,
                                "start_byte": s.range.start_byte,
                                "end_byte": s.range.end_byte,
                                "start_line": s.range.start.row + 1,
                                "end_line": s.range.end.row + 1,
                            },
                            "source": bounded_snippet,
                            "truncated": snippet_truncated,
                            "graph": graph_json,
                        })
                    }
                    None => json!({
                        "found": false,
                        "path": rel_path,
                        "backend": backend,
                        "name": name,
                        "graph": graph_json,
                    }),
                };
                if payload.to_string().len() > budget
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.remove("graph");
                    obj.insert("truncated".to_string(), json!(true));
                }
                Ok(payload)
            }
            "symbol.references" => {
                let name = args
                    .get("name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let refs = resolver
                    .find_references(&source_text, name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let total = refs.len();
                let mut items = Vec::new();
                let mut used_bytes = 64usize;
                let mut truncated = false;
                for r in refs {
                    let entry = json!({
                        "name": r.name,
                        "start_byte": r.range.start_byte,
                        "end_byte": r.range.end_byte,
                        "line": r.range.start.row + 1,
                        "column": r.range.start.column + 1,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                Ok(json!({
                    "path": rel_path,
                    "name": name,
                    "backend": backend,
                    "references": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "symbol_info_budget": budget,
                }))
            }
            _ => Err(ToolFailure::new(
                "tool_not_found",
                "unknown symbol query tool",
            )),
        }
    }

    /// Execute multiple MCP tool steps sequentially inside a single request (`T-10.3`, `T-15.5`).
    ///
    /// Supports inter-step variable piping (`$step.<id>.<field_path>`, `$prev.<field_path>`,
    /// and `${step.<id>.<field_path>}` string templates) as well as per-step `filter` and
    /// `project` field projections to minimize context token consumption.
    fn handle_batch_exec(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        call_id: &str,
    ) -> Result<Value, ToolFailure> {
        const MAX_BATCH_STEPS: usize = 16;
        const MAX_BATCH_FANOUT: usize = 64;
        let steps = args
            .get("steps")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ToolFailure::new("invalid_params", "steps array is required"))?;
        if steps.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                "steps array must contain at least one tool step",
            ));
        }
        if steps.len() > MAX_BATCH_STEPS {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("batch.exec supports at most {MAX_BATCH_STEPS} steps per request"),
            ));
        }
        let return_only_final = args
            .get("return_only_final")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let stop_on_error = args
            .get("stop_on_error")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let default_ticket_id = args.get("ticket_id").and_then(|v| v.as_str());
        let top_project = parse_projection_paths(args.get("project"))?;
        let top_aggregate = args.get("aggregate");

        let mut step_outputs: std::collections::HashMap<String, Value> =
            std::collections::HashMap::new();
        let mut results: Vec<Value> = Vec::with_capacity(steps.len());
        let mut last_result = Value::Null;
        let mut all_ok = true;

        for (idx, step) in steps.iter().enumerate() {
            let Some(step_obj) = step.as_object() else {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {idx} must be an object with 'name' and optional 'arguments'"),
                ));
            };
            let step_id_opt = step_obj
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let step_tool = step_obj
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", format!("step {idx} missing 'name'"))
                })?;
            if step_tool == "batch.exec" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "nested batch.exec is not allowed",
                ));
            }
            if !self.is_tool_allowed(workspace_id, step_tool) {
                return Err(ToolFailure::new(
                    "tool_denied",
                    format!("step {idx} tool '{step_tool}' is not allowed by workspace policy"),
                ));
            }

            if let Some(when_spec) = step_obj.get("when")
                && !eval_batch_when(when_spec, &step_outputs, &last_result, idx)?
            {
                let skip_val = json!({ "skipped": true });
                step_outputs.insert(idx.to_string(), skip_val.clone());
                if let Some(ref sid) = step_id_opt {
                    step_outputs.insert(sid.clone(), skip_val.clone());
                }
                last_result = skip_val.clone();
                if !return_only_final {
                    let mut entry = json!({
                        "step": idx,
                        "name": step_tool,
                        "ok": true,
                        "skipped": true,
                        "result": skip_val,
                    });
                    if let Some(ref sid) = step_id_opt
                        && let Some(obj) = entry.as_object_mut()
                    {
                        obj.insert("id".to_string(), json!(sid));
                    }
                    results.push(entry);
                }
                continue;
            }

            let raw_step_args = step_obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let step_project = parse_projection_paths(step_obj.get("project"))?;
            let step_filter = step_obj.get("filter");
            let step_aggregate = step_obj.get("aggregate");

            if let Some(for_each_spec) = step_obj.get("for_each") {
                let items = resolve_batch_for_each_items(
                    for_each_spec,
                    &step_outputs,
                    &last_result,
                    idx,
                    MAX_BATCH_FANOUT,
                )?;
                let item_alias = step_obj
                    .get("as")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("item");

                let mut fanout_items: Vec<Value> = Vec::with_capacity(items.len());
                let mut step_had_error = false;
                for (item_idx, item_val) in items.iter().enumerate() {
                    let loop_ctx = BatchLoopCtx {
                        alias: item_alias,
                        item: item_val,
                        index: item_idx,
                    };
                    let mut iter_args = interpolate_batch_value_with_loop(
                        &raw_step_args,
                        &step_outputs,
                        &last_result,
                        Some(&loop_ctx),
                        idx,
                    )?;
                    if let Some(tid) = default_ticket_id
                        && let Some(obj) = iter_args.as_object_mut()
                        && !obj.contains_key("ticket_id")
                    {
                        obj.insert("ticket_id".to_string(), json!(tid));
                    }

                    let iter_call_id = format!("{call_id}_s{idx}_i{item_idx}");
                    match self.dispatch_args(
                        workspace_id,
                        step_tool,
                        agent_id,
                        session_id,
                        &iter_args,
                        &iter_call_id,
                    ) {
                        Ok(mut val) => {
                            if let Some(filter_spec) = step_filter {
                                val = apply_batch_filter(val, filter_spec, idx)?;
                            }
                            if let Some(ref paths) = step_project {
                                val = apply_batch_projection(&val, paths);
                            }
                            fanout_items.push(val);
                        }
                        Err(e) => {
                            all_ok = false;
                            step_had_error = true;
                            if stop_on_error {
                                return Err(ToolFailure::new(
                                    &e.code,
                                    format!(
                                        "batch step {idx} ('{step_tool}') item {item_idx} failed: {}",
                                        e.message
                                    ),
                                ));
                            }
                            fanout_items.push(json!({ "error": e.code, "message": e.message }));
                        }
                    }
                }

                let mut combined = Value::Array(fanout_items);
                if let Some(agg_spec) = step_aggregate {
                    combined = apply_batch_aggregate(combined, agg_spec, idx)?;
                }

                step_outputs.insert(idx.to_string(), combined.clone());
                if let Some(ref sid) = step_id_opt {
                    step_outputs.insert(sid.clone(), combined.clone());
                }
                last_result = combined.clone();
                if !return_only_final {
                    let mut entry = json!({
                        "step": idx,
                        "name": step_tool,
                        "ok": !step_had_error,
                        "fanout_count": items.len(),
                        "result": combined,
                    });
                    if let Some(ref sid) = step_id_opt
                        && let Some(obj) = entry.as_object_mut()
                    {
                        obj.insert("id".to_string(), json!(sid));
                    }
                    results.push(entry);
                }
                continue;
            }

            let mut step_args =
                interpolate_batch_value(&raw_step_args, &step_outputs, &last_result, idx)?;
            if let Some(tid) = default_ticket_id
                && let Some(obj) = step_args.as_object_mut()
                && !obj.contains_key("ticket_id")
            {
                obj.insert("ticket_id".to_string(), json!(tid));
            }

            let step_call_id = format!("{call_id}_s{idx}");
            match self.dispatch_args(
                workspace_id,
                step_tool,
                agent_id,
                session_id,
                &step_args,
                &step_call_id,
            ) {
                Ok(mut val) => {
                    if let Some(filter_spec) = step_filter {
                        val = apply_batch_filter(val, filter_spec, idx)?;
                    }
                    if let Some(ref paths) = step_project {
                        val = apply_batch_projection(&val, paths);
                    }
                    if let Some(agg_spec) = step_aggregate {
                        val = apply_batch_aggregate(val, agg_spec, idx)?;
                    }
                    step_outputs.insert(idx.to_string(), val.clone());
                    if let Some(ref sid) = step_id_opt {
                        step_outputs.insert(sid.clone(), val.clone());
                    }
                    last_result = val.clone();
                    if !return_only_final {
                        let mut entry = json!({
                            "step": idx,
                            "name": step_tool,
                            "ok": true,
                            "result": val,
                        });
                        if let Some(ref sid) = step_id_opt
                            && let Some(obj) = entry.as_object_mut()
                        {
                            obj.insert("id".to_string(), json!(sid));
                        }
                        results.push(entry);
                    }
                }
                Err(e) => {
                    all_ok = false;
                    if stop_on_error {
                        return Err(ToolFailure::new(
                            &e.code,
                            format!("batch step {idx} ('{step_tool}') failed: {}", e.message),
                        ));
                    }
                    let err_val = json!({ "error": e.code, "message": e.message });
                    step_outputs.insert(idx.to_string(), err_val.clone());
                    if let Some(ref sid) = step_id_opt {
                        step_outputs.insert(sid.clone(), err_val.clone());
                    }
                    last_result = err_val;
                    if !return_only_final {
                        let mut entry = json!({
                            "step": idx,
                            "name": step_tool,
                            "ok": false,
                            "error": e.code,
                            "message": e.message,
                        });
                        if let Some(ref sid) = step_id_opt
                            && let Some(obj) = entry.as_object_mut()
                        {
                            obj.insert("id".to_string(), json!(sid));
                        }
                        results.push(entry);
                    }
                }
            }
        }

        if let Some(ref paths) = top_project {
            last_result = apply_batch_projection(&last_result, paths);
        }
        if let Some(agg_spec) = top_aggregate {
            last_result = apply_batch_aggregate(last_result, agg_spec, steps.len())?;
        }

        let executed = steps.len();
        if return_only_final {
            Ok(json!({
                "ok": all_ok,
                "steps_executed": executed,
                "result": last_result,
            }))
        } else {
            Ok(json!({
                "ok": all_ok,
                "steps_executed": executed,
                "results": results,
                "result": last_result,
            }))
        }
    }

    fn handle_buffer_commit(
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
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;

        // Run janitor tick first so expired virtual sessions move to `pending` and freeze.
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let excluded_pending = self.collect_pending_tickets_json(workspace_id);

        let (ticket, proj_dir, symbol_source_mode) = {
            let conn = mcp_studio_core::lock(&self.db);
            let t = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            (t, PathBuf::from(&ws.project_dir), ws.symbol_source)
        };
        if ticket.state == "pending" {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, tid);
            return Ok(json!({
                "committed": false,
                "ticket_id": tid,
                "excluded_pending": excluded_pending,
            }));
        }
        if !ticket_owned_by(&ticket, agent_id, session_id) {
            return Err(ToolFailure::new(
                "ticket_not_owned",
                format!("ticket '{tid}' is not owned by this session/agent"),
            ));
        }

        // Optimistic contract-version staleness check (D24).
        {
            let bases: Vec<(String, i64)> = args
                .get("base_versions")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                        .collect()
                })
                .unwrap_or_default();
            let conn = mcp_studio_core::lock(&self.db);
            let stale =
                repo::commit_stale_check(conn.conn(), workspace_id, tid, &bases).map_err(fail)?;
            if !stale.is_empty() {
                return Err(ToolFailure::new(
                    "stale_reference",
                    serde_json::to_string(&json!({
                        "message": "stale reference: re-read latest plan version before committing",
                        "stale": stale,
                    }))
                    .unwrap_or_default(),
                ));
            }
        }

        let auto_format = args
            .get("format")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let run_diag_gate = args
            .get("check_diagnostics")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| symbol_source_mode.eq_ignore_ascii_case("lsp"));
        let diag_resolver = if run_diag_gate {
            let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
                .unwrap_or(mcp_studio_ast_engine::SymbolSourceMode::Auto);
            Some(mcp_studio_ast_engine::CompositeSymbolSource::new(
                mode, &proj_dir,
            ))
        } else {
            None
        };

        let manifest = repo::parse_ticket_files(&ticket.files_json);
        let committed_entries = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.commit_ticket(
                workspace_id,
                &proj_dir,
                tid,
                &manifest,
                auto_format,
                diag_resolver.as_ref(),
                now,
            )
            .map_err(|e| ToolFailure::new("commit_failed", e))?
        };

        let mut provenance_ids: Vec<i64> = Vec::with_capacity(committed_entries.len());
        {
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, tid) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to release ticket locks after buffer.commit",
                        "workspace_id": workspace_id,
                        "ticket_id": tid,
                        "error": e.to_string(),
                    })
                );
            }
            for entry in &committed_entries {
                match entry {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        before_hash,
                        after_hash,
                        before_content,
                        unified_diff,
                        ..
                    } => {
                        match mcp_studio_storage::edit_provenance::record_entry(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            path,
                            "published",
                            before_hash,
                            after_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        let abs = proj_dir.join(path);
                        if let Ok(content) = std::fs::read_to_string(&abs) {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                    }
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        before_content,
                        unified_diff,
                    } => {
                        let empty_hash = mcp_studio_core::editor::diff::sha256_bytes(&[]);
                        match mcp_studio_storage::edit_provenance::record_entry(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            path,
                            "deleted",
                            before_hash,
                            &empty_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record delete edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                            conn.conn(),
                            workspace_id,
                            path,
                        ) {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to remove deleted file from symbol index after buffer.commit",
                                    "workspace_id": workspace_id,
                                    "ticket_id": tid,
                                    "path": path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                }
            }
        }

        let (first_path, first_bytes) = committed_entries
            .first()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, bytes, .. } => {
                    (path.clone(), *bytes)
                }
                crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                    (path.clone(), 0)
                }
            })
            .unwrap_or_default();
        let committed_files: Vec<Value> = committed_entries
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                let prov_id = provenance_ids.get(idx).copied();
                match e {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        bytes,
                        before_hash,
                        after_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "published",
                        "path": path,
                        "bytes": bytes,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "after_hash": after_hash,
                        "unified_diff": unified_diff,
                    }),
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "deleted",
                        "path": path,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "unified_diff": unified_diff,
                    }),
                }
            })
            .collect();

        {
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = mcp_studio_storage::profile::record_workspace_audit_change(
                conn.conn(),
                workspace_id,
                now,
            ) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to record workspace audit change on buffer.commit",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
            }
        }

        Ok(json!({
            "committed": true,
            "ticket_id": tid,
            "path": first_path,
            "bytes": first_bytes,
            "committed_files": committed_files,
            "excluded_pending": excluded_pending,
        }))
    }

    fn handle_virtual_merge(
        &self,
        workspace_id: &str,
        _agent_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        // Expire overdue virtual sessions to `pending` and freeze them before merging (D28).
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let requested: Vec<String> = args
            .get("ticket_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let candidates: Vec<String> = if requested.is_empty() {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            let mut ids = ve.open_ticket_ids(workspace_id);
            ids.sort();
            ids
        } else {
            requested
        };

        let proj_dir = {
            let conn = mcp_studio_core::lock(&self.db);
            workspace_project_dir(conn.conn(), workspace_id).ok_or_else(|| {
                ToolFailure::new("invalid_params", "workspace project_dir is not configured")
            })?
        };

        let mut merged = Vec::new();
        let mut excluded_pending = Vec::new();
        let mut errors = Vec::new();

        for tid in candidates {
            let ticket_opt = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::get_ticket(conn.conn(), workspace_id, &tid).map_err(fail)?
            };
            let Some(t) = ticket_opt else {
                continue;
            };
            if t.state == "pending" {
                {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.freeze_ticket(workspace_id, &tid);
                }
                excluded_pending.push(json!({
                    "ticket_id": tid,
                    "reason": if t.pending_reason.is_empty() { "pending" } else { t.pending_reason.as_str() },
                }));
                continue;
            }
            let st_ok = domain::TicketState::parse(&t.state).is_some_and(|s| s.allows_work());
            if !st_ok {
                continue;
            }

            let manifest = repo::parse_ticket_files(&t.files_json);
            let commit_res = {
                let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                ve.commit_ticket(workspace_id, &proj_dir, &tid, &manifest, false, None, now)
            };
            match commit_res {
                Ok(entries) => {
                    let conn = mcp_studio_core::lock(&self.db);
                    if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, &tid) {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "failed to release ticket locks after buffer.merge_pending",
                                "workspace_id": workspace_id,
                                "ticket_id": tid,
                                "error": e.to_string(),
                            })
                        );
                    }
                    for entry in entries {
                        match entry {
                            crate::virtual_editor::CommittedFileEntry::Published {
                                path,
                                bytes,
                                before_hash,
                                after_hash,
                                before_content,
                                unified_diff,
                            } => {
                                let prov_id =
                                    match mcp_studio_storage::edit_provenance::record_entry(
                                        conn.conn(),
                                        workspace_id,
                                        &tid,
                                        t.owner_agent.as_deref().unwrap_or(""),
                                        &path,
                                        "published",
                                        &before_hash,
                                        &after_hash,
                                        &before_content,
                                        &unified_diff,
                                        now,
                                    ) {
                                        Ok(id) => Some(id),
                                        Err(e) => {
                                            self.metrics
                                                .persist_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                            eprintln!(
                                                "{}",
                                                json!({
                                                    "level": "warn",
                                                    "msg": "failed to record edit_provenance on buffer.merge_pending",
                                                    "workspace_id": workspace_id,
                                                    "ticket_id": tid,
                                                    "path": path,
                                                    "error": e.to_string(),
                                                })
                                            );
                                            None
                                        }
                                    };
                                merged.push(json!({
                                    "ticket_id": tid,
                                    "op": "published",
                                    "path": path,
                                    "bytes": bytes,
                                    "provenance_id": prov_id,
                                    "unified_diff": unified_diff,
                                }));
                            }
                            crate::virtual_editor::CommittedFileEntry::Deleted {
                                path,
                                before_hash,
                                before_content,
                                unified_diff,
                            } => {
                                let empty_hash = mcp_studio_core::editor::diff::sha256_bytes(&[]);
                                let prov_id =
                                    match mcp_studio_storage::edit_provenance::record_entry(
                                        conn.conn(),
                                        workspace_id,
                                        &tid,
                                        t.owner_agent.as_deref().unwrap_or(""),
                                        &path,
                                        "deleted",
                                        &before_hash,
                                        &empty_hash,
                                        &before_content,
                                        &unified_diff,
                                        now,
                                    ) {
                                        Ok(id) => Some(id),
                                        Err(e) => {
                                            self.metrics
                                                .persist_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                            eprintln!(
                                                "{}",
                                                json!({
                                                    "level": "warn",
                                                    "msg": "failed to record delete edit_provenance on buffer.merge_pending",
                                                    "workspace_id": workspace_id,
                                                    "ticket_id": tid,
                                                    "path": path,
                                                    "error": e.to_string(),
                                                })
                                            );
                                            None
                                        }
                                    };
                                merged.push(json!({
                                    "ticket_id": tid,
                                    "op": "deleted",
                                    "path": path,
                                    "provenance_id": prov_id,
                                    "unified_diff": unified_diff,
                                }));
                            }
                        }
                    }
                }
                Err(e) => {
                    errors.push(json!({
                        "ticket_id": tid,
                        "error": e,
                    }));
                }
            }
        }

        // Also include any other workspace tickets currently in `pending` state.
        for extra in self.collect_pending_tickets_json(workspace_id) {
            let extra_id = extra.get("ticket_id").and_then(|v| v.as_str());
            if let Some(eid) = extra_id
                && !excluded_pending
                    .iter()
                    .any(|p| p.get("ticket_id").and_then(|v| v.as_str()) == Some(eid))
            {
                excluded_pending.push(extra);
            }
        }

        Ok(json!({
            "merged": merged,
            "excluded_pending": excluded_pending,
            "errors": errors,
        }))
    }

    fn collect_pending_tickets_json(&self, workspace_id: &str) -> Vec<Value> {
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
    fn handle_workflow_status(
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
            profiling_skipped,
            user_profile_skipped,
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
                    .unwrap_or_default();
            let tickets = repo::list_tickets(conn.conn(), workspace_id, None).unwrap_or_default();
            let mut blocked_by_dep = std::collections::HashSet::new();
            if let Ok(mut stmt) = conn.conn().prepare(
                "SELECT d.ticket_id
                 FROM ticket_dependencies d
                 JOIN tickets t2 ON t2.workspace_id = d.workspace_id AND t2.id = d.depends_on_id
                 WHERE d.workspace_id = ?1 AND t2.state != 'done'",
            ) && let Ok(rows) = stmt.query_map(params![workspace_id], |r| r.get::<_, String>(0))
            {
                for tid in rows.flatten() {
                    blocked_by_dep.insert(tid);
                }
            }
            let sess_rec = session_id.and_then(|sid| {
                mcp_studio_storage::mcp_sessions::get_session(conn.conn(), workspace_id, sid)
                    .ok()
                    .flatten()
            });
            let user_profile = mcp_studio_storage::profile::get_user_profile(conn.conn())
                .ok()
                .flatten();
            let changes_since_audit =
                mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), workspace_id)
                    .unwrap_or(0);
            let profiling_skipped = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                conn.conn(),
                workspace_id,
            )
            .unwrap_or(false);
            let user_profile_skipped =
                mcp_studio_storage::profile::is_user_profile_skipped(conn.conn()).unwrap_or(false);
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
                profiling_skipped,
                user_profile_skipped,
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
        let role_name = if can_manage_tickets {
            "lead_planner"
        } else {
            "worker"
        };

        let tier_report = proj_dir
            .as_deref()
            .map(|d| crate::knowledges::inspect_knowledge_tiers_in(d, &knowledge_dir));
        let tier1_ready = tier_report.as_ref().is_some_and(|r| r.tier1_ready);
        let project_profile = proj_dir.as_deref().and_then(|d| {
            crate::knowledges::read_project_profile_in(d, &knowledge_dir)
                .ok()
                .flatten()
        });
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
        let audit_due = project_profile
            .as_ref()
            .is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n));
        let compact_digest = mcp_studio_core::profile::build_compact_constitution_digest(
            user_profile.as_ref(),
            project_profile.as_ref(),
            audit_due,
        );

        let mut ready_to_claim = Vec::new();
        let mut my_priority_tickets = Vec::new();
        let mut requested_tickets = Vec::new();
        let mut emergency_tickets = Vec::new();
        let mut in_progress = Vec::new();
        let mut blocked = Vec::new();
        let mut pending = Vec::new();
        let mut my_active_tickets = Vec::new();
        let mut review_or_done_count = 0usize;

        for t in &tickets {
            let summary = json!({
                "id": t.id,
                "plan_id": t.plan_id,
                "milestone": if t.milestone.is_empty() { None } else { Some(t.milestone.as_str()) },
                "title": t.title,
                "ticket_type": t.ticket_type,
                "state": t.state,
                "request_urgency": t.request_urgency,
                "created_by_session_id": t.created_by_session_id,
                "emergency_at": t.emergency_at,
                "files": repo::parse_ticket_files(&t.files_json),
            });
            if let Some(sid) = session_id
                && t.mcp_session_id.as_deref() == Some(sid)
                && matches!(t.state.as_str(), "claimed" | "in_progress" | "unfinished")
            {
                my_active_tickets.push(summary.clone());
            }
            match t.state.as_str() {
                "requested" => {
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
                    } else if let Some(ref creator_sid) = t.created_by_session_id {
                        if session_id == Some(creator_sid.as_str()) {
                            my_priority_tickets.push(summary.clone());
                            ready_to_claim.push(summary);
                        }
                    } else {
                        ready_to_claim.push(summary);
                    }
                }
                "claimed" | "in_progress" | "unfinished" => in_progress.push(summary),
                "blocked" => blocked.push(summary),
                "pending" => pending.push(summary),
                "review" | "done" => review_or_done_count += 1,
                _ => {}
            }
        }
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
        let active_plans_json: Vec<Value> = plans
            .iter()
            .filter(|p| matches!(p.status.as_str(), "draft" | "ready" | "promoted"))
            .map(|p| {
                let drafts = mcp_studio_storage::plans::parse_draft_tickets(&p.draft_tickets_json);
                json!({
                    "plan_id": p.id,
                    "title": p.title,
                    "kind": p.kind,
                    "status": p.status,
                    "draft_ticket_count": drafts.len(),
                    "approved": p.approved_at.is_some(),
                })
            })
            .collect();

        let (current_stage, action_mode, next_tool, next_reason, poll_after_ms) =
            if can_manage_tickets && !requested_tickets.is_empty() {
                let first_id = requested_tickets[0]["id"].as_str().unwrap_or("");
                let urg = requested_tickets[0]["request_urgency"]
                    .as_str()
                    .unwrap_or("normal");
                (
                    "execution",
                    "review_request",
                    "ticket.approve_request",
                    format!(
                        "Worker bugfix request '{first_id}' (urgency='{urg}') awaits Lead Planner review. Inspect via ticket.read and call ticket.approve_request or ticket.reject_request before creating new plans/tickets."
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
                        "Your requested/emergency bugfix ticket '{first_id}' (state='{first_state}') is ready for you to claim and must be completed by your session. Call ticket.claim immediately."
                    ),
                    Value::Null,
                )
            } else if !my_active_tickets.is_empty() {
                let first_id = my_active_tickets[0]["id"].as_str().unwrap_or("");
                let first_state = my_active_tickets[0]["state"].as_str().unwrap_or("");
                if first_state == "claimed" {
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
                (
                if profiling_required { "profile_onboarding" } else if !tier1_ready { "bootstrap_knowledge" } else if !in_progress.is_empty() || !pending.is_empty() { "execution" } else { "planning" },
                "wait",
                "workflow.status",
                "Your session is a 'worker' (ticket.create delegation is OFF in Dashboard -> Connected Sessions) and no open tickets are ready to claim yet. WAIT and poll workflow.status (or ticket.list) every ~15s until the Lead Planner or Operator creates/promotes tickets — do NOT call ticket.create or plan.create (will return 403 ticket_create_not_delegated).".to_string(),
                json!(15_000),
            )
            } else if profiling_required {
                let (tool_name, reason) = if user_profiling_required && project_profiling_required {
                    (
                        "profile.set_user",
                        format!(
                            "Fresh (greenfield) workspace: Global User Profile and Tier 0 {knowledge_dir}/project-profile.md are missing (planning/knowledge tools are hard-blocked). Project profiling is MANDATORY for fresh projects (must reach >= 80% shared definition confidence and explicit user_confirmed=true). Global User Profile is optional only if the user confirms 'yes, skip user-profiling'. Act as a gatekeeper: interview ONE question at a time (prompt 'mcp-studio-profile-onboarding'), clarify vague/contradictory answers, confirm the summary, then save via profile.set_user + profile.set_project."
                        ),
                    )
                } else if user_profiling_required {
                    (
                        "profile.set_user",
                        "Fresh (greenfield) workspace: Global User Profile is missing (blocked until completed or explicitly confirmed skipped). Interview the user ONE question at a time as a gatekeeper, clarify vague or contradictory preferences, confirm the summary, then call profile.set_user. If the user asks to skip, ask them to press or type 'yes, skip user-profiling' BEFORE calling profile.skip(scope='user', confirmation='yes, skip user-profiling').".to_string(),
                    )
                } else if is_brownfield {
                    (
                        "profile.set_project",
                        format!(
                            "Existing (brownfield) workspace: Tier 0 {knowledge_dir}/project-profile.md is missing (planning/knowledge tools are blocked until aligned). Follow the brownfield profiling protocol: (1) inspect {knowledge_dir}/ if present via knowledge.list/knowledge.read; (2) ask the user's permission to inspect source files (file.list, file.read, code.grep, symbol.*) to verify project profiling accurately; (3) present the draft project profile AND ask the user about any missing/unclear items; (4) save via profile.set_project(user_confirmed=true, confidence_score>=80) ONLY once shared definition confidence is >= 80% and the user confirms."
                        ),
                    )
                } else {
                    (
                        "profile.set_project",
                        format!(
                            "Fresh (greenfield) workspace: Tier 0 {knowledge_dir}/project-profile.md is MANDATORY and cannot be skipped. Run the project onboarding interview ONE question at a time as a gatekeeper, challenge ambiguities, present the summary for confirmation, and call profile.set_project(user_confirmed=true, confidence_score>=80) once shared definition confidence is >= 80%."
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
            "audit_skills": project_profile.as_ref().map(|p| p.audit_skills.clone()).unwrap_or_default(),
            "dod": project_profile.as_ref().map(|p| json!({
                "preset": p.dod_preset.as_str(),
                "items": p.dod_items,
            })),
        });

        Ok(json!({
            "workspace_id": workspace_id,
            "knowledge_dir": knowledge_dir,
            "current_stage": current_stage,
            "knl_view_detected": crate::knowledges::is_knl_view_installed(),
            "require_plan_approval": require_approval,
            "active_profile": active_profile_json,
            "session_role": {
                "session_id": session_id,
                "alias": sess_rec.as_ref().map(|s| s.alias.as_str()).filter(|a| !a.is_empty()),
                "role": role_name,
                "can_manage_tickets": can_manage_tickets,
                "can_write_knowledge": can_write_knowledge,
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
                    "If a worker discovers a concrete bug outside active ticket scope, submit ticket.request (bugfix, reason, knowledge_refs, files, urgency='normal'|'emergency'; emergency max 5 active/session, 1-minute auto-escalation).",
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

    /// Run full D32 readiness gate validation for a Plan (structure, DAG, knowledge_refs,
    /// and cross-ticket D31 manifest dry-run in topological creation order).
    #[allow(clippy::type_complexity)]
    fn validate_plan_readiness(
        &self,
        conn: &rusqlite::Connection,
        workspace_id: &str,
        plan: &mcp_studio_storage::plans::Plan,
    ) -> Result<
        (
            Vec<mcp_studio_core::plans::DraftTicketSpec>,
            Vec<String>,
            Vec<mcp_studio_core::plans::PlanValidationIssue>,
        ),
        ToolFailure,
    > {
        use mcp_studio_core::plans::{PlanValidationIssue, validate_plan_structure};
        let milestones = mcp_studio_storage::plans::parse_milestones(&plan.milestones_json);
        let raw_drafts = mcp_studio_storage::plans::parse_draft_tickets(&plan.draft_tickets_json);
        let plan_krefs: Vec<String> =
            serde_json::from_str(&plan.knowledge_refs_json).unwrap_or_default();

        let (norm_drafts, topo_order) =
            match validate_plan_structure(&plan.title, &plan.goal, &milestones, &raw_drafts) {
                Ok(v) => v,
                Err(issues) => return Ok((Vec::new(), plan_krefs, issues)),
            };

        let mut issues: Vec<PlanValidationIssue> = Vec::new();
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
        let plan_kdir = ws_info
            .as_ref()
            .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
            .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string());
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
                    } else {
                        norm_tk_krefs.push(r.clone());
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
                                        let resolver =
                                            mcp_studio_ast_engine::CompositeSymbolSource::new(
                                                mode, dir,
                                            )
                                            .with_file_path(&target.path);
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
    fn handle_plan_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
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
                let mut out = Vec::with_capacity(list.len());
                for p in &list {
                    let prog =
                        plan_repo::plan_progress(conn, workspace_id, &p.id).unwrap_or_default();
                    let drafts = plan_repo::parse_draft_tickets(&p.draft_tickets_json);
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
                let prog = plan_repo::plan_progress(conn, workspace_id, &p.id).unwrap_or_default();
                let promoted_tickets =
                    plan_repo::list_plan_tickets(conn, workspace_id, &p.id).unwrap_or_default();
                Ok(json!({
                    "plan_id": p.id,
                    "title": p.title,
                    "goal": p.goal,
                    "kind": p.kind,
                    "status": p.status,
                    "knowledge_refs": serde_json::from_str::<Value>(&p.knowledge_refs_json).unwrap_or(json!([])),
                    "milestones": plan_repo::parse_milestones(&p.milestones_json),
                    "draft_tickets": plan_repo::parse_draft_tickets(&p.draft_tickets_json),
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
                    self.validate_plan_readiness(conn, workspace_id, &p)?;
                let valid = issues.is_empty();
                let mut status = p.status.clone();
                if valid && p.status == "draft" {
                    let updated = plan_repo::mark_plan_ready(conn, workspace_id, plan_id, now)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    status = updated.status;
                }
                let require_approval = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten()
                    .is_some_and(|w| w.require_plan_approval);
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
                    self.validate_plan_readiness(conn, workspace_id, &p)?;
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
                let require_approval = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten()
                    .is_some_and(|w| w.require_plan_approval);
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

    fn handle_git_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        args: &Value,
        now: i64,
        is_write: bool,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir, ignored_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .ok()
                .flatten()
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            let dir = if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            } else {
                PathBuf::from(&ws.project_dir)
            };
            let ignored: Vec<String> =
                serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
            (dir, ignored)
        };
        let ctx = crate::git_ops::GitCtx {
            project_dir: &proj_dir,
            trusted_dir_projects: &self.trusted_dir_projects,
            ignored_paths: &ignored_paths,
            max_answer_chars: self.max_tool_answer_chars(),
        };

        if !is_write {
            return crate::git_ops::handle_git_read(&ctx, tool, args);
        }

        let (result, meta) = crate::git_ops::handle_git_write(&ctx, tool, args)?;
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::audit(
                conn.conn(),
                "oauth",
                Some(agent_id),
                tool,
                Some(workspace_id),
                Some("workspace"),
                Some(workspace_id),
                &meta.to_string(),
                now,
            )
            .map_err(|e| fail(TicketError::Db(e)))?;
        }
        Ok(result)
    }

    fn handle_gh_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        args: &Value,
        now: i64,
        is_write: bool,
    ) -> Result<Value, ToolFailure> {
        let proj_dir = {
            let conn = mcp_studio_core::lock(&self.db);
            workspace_project_dir(conn.conn(), workspace_id)
        };
        let ctx = crate::gh_ops::GhCtx {
            project_dir: proj_dir.as_deref(),
            max_answer_chars: self.max_tool_answer_chars(),
        };

        if !is_write {
            return crate::gh_ops::handle_gh_read(&ctx, tool, args);
        }

        let (result, meta) = crate::gh_ops::handle_gh_write(&ctx, tool, args)?;
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::audit(
                conn.conn(),
                "oauth",
                Some(agent_id),
                tool,
                Some(workspace_id),
                Some("workspace"),
                Some(workspace_id),
                &meta.to_string(),
                now,
            )
            .map_err(|e| fail(TicketError::Db(e)))?;
        }
        Ok(result)
    }

    /// Profile & Constitution tools (`profile.get`, `profile.set_user`, `profile.set_project`,
    /// `profile.mark_audit_done` — F23 / D41).
    /// Hard gate: block greenfield planning/knowledge mutations until profiling is completed
    /// or explicitly confirmed skipped by the user.
    fn require_profiling_gate(&self, workspace_id: &str) -> Result<(), ToolFailure> {
        let (proj_dir, knowledge_dir, user_profile_ready, user_profile_skipped, ws_skipped) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .ok()
                .flatten();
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
                .ok()
                .flatten()
                .is_some();
            let u_skip =
                mcp_studio_storage::profile::is_user_profile_skipped(conn.conn()).unwrap_or(false);
            let w_skip = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                conn.conn(),
                workspace_id,
            )
            .unwrap_or(false);
            (dir, kdir, u_ready, u_skip, w_skip)
        };

        let Some(dir) = proj_dir else {
            return Ok(());
        };
        let is_brownfield = crate::knowledges::is_brownfield_project_in(&dir, &knowledge_dir);
        let project_profile_ready =
            crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
                .ok()
                .flatten()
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

    fn handle_profile_tool(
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
                workspace_project_dir(conn.conn(), workspace_id),
                workspace_knowledge_dir(conn.conn(), workspace_id),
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
                let (user_profile, changes_since_audit, profiling_skipped, user_profile_skipped) = {
                    let conn = mcp_studio_core::lock(&self.db);
                    let u = mcp_studio_storage::profile::get_user_profile(conn.conn())
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let c = mcp_studio_storage::profile::get_workspace_audit_changes(
                        conn.conn(),
                        workspace_id,
                    )
                    .unwrap_or(0);
                    let sk = mcp_studio_storage::profile::is_workspace_profiling_skipped(
                        conn.conn(),
                        workspace_id,
                    )
                    .unwrap_or(false);
                    let usk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                        .unwrap_or(false);
                    (u, c, sk, usk)
                };
                let project_mode = if proj_dir
                    .as_deref()
                    .is_some_and(|d| crate::knowledges::is_brownfield_project_in(d, &knowledge_dir))
                {
                    "brownfield"
                } else {
                    "greenfield"
                };
                let project_profile = proj_dir.as_deref().and_then(|d| {
                    crate::knowledges::read_project_profile_in(d, &knowledge_dir)
                        .ok()
                        .flatten()
                });
                let audit_due = project_profile
                    .as_ref()
                    .is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n));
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
                    "recommended_audit_skills": recommended,
                }))
            }
            "profile.set_user" => {
                let mut profile = {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::profile::get_user_profile(conn.conn())
                        .ok()
                        .flatten()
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
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                            conn.conn(),
                            workspace_id,
                            sid,
                            now,
                        )
                        .unwrap_or(false)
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
                    .ok()
                    .flatten()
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
                    .unwrap_or(false);
                    let u_sk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn())
                        .unwrap_or(false);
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
                    "reset_at": now,
                }))
            }
            _ => Err(ToolFailure::new("unknown_tool", "unknown profile tool")),
        }
    }

    fn handle_knowledge_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir_opt, knowledge_dir) = {
            let conn = mcp_studio_core::lock(&self.db);
            (
                workspace_project_dir(conn.conn(), workspace_id),
                workspace_knowledge_dir(conn.conn(), workspace_id),
            )
        };
        let proj_dir = proj_dir_opt.ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("workspace project_dir is not configured for {knowledge_dir}/ access"),
            )
        })?;

        match tool {
            "knowledge.list" => {
                let files = crate::knowledges::list_knowledge_files_in(&proj_dir, &knowledge_dir)
                    .map_err(|e| ToolFailure::new("knowledge_error", e))?;
                Ok(json!({
                    "knowledge_dir": knowledge_dir,
                    "files": files,
                    "knl_view_detected": crate::knowledges::is_knl_view_installed(),
                }))
            }
            "knowledge.read" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let (norm, content) =
                    crate::knowledges::read_knowledge_file_in(&proj_dir, &knowledge_dir, path)
                        .map_err(|e| ToolFailure::new("knowledge_error", e))?;
                Ok(json!({ "knowledge_dir": knowledge_dir, "path": norm, "content": content }))
            }
            "knowledge.write" => {
                let delegated = match session_id {
                    Some(sid) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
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
                        "knowledge_write_not_delegated",
                        "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                    ));
                }
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                let append = args
                    .get("append")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                crate::knowledges::write_knowledge_file_in(
                    &proj_dir,
                    &knowledge_dir,
                    path,
                    content,
                    append,
                )
                .map_err(|e| ToolFailure::new("knowledge_error", e))
            }
            "knowledge.scaffold" => {
                let delegated = match session_id {
                    Some(sid) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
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
                        "knowledge_write_not_delegated",
                        "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                    ));
                }
                let preset = args
                    .get("preset")
                    .and_then(|v| v.as_str())
                    .unwrap_or("minimal");
                let feature_slug = args.get("feature_slug").and_then(|v| v.as_str());
                let project_name = args.get("project_name").and_then(|v| v.as_str());
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                crate::knowledges::scaffold_knowledge_in(
                    &proj_dir,
                    &knowledge_dir,
                    preset,
                    feature_slug,
                    project_name,
                    overwrite,
                )
                .map_err(|e| ToolFailure::new("knowledge_error", e))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown knowledge tool")),
        }
    }

    /// Handle `memory.list` / `memory.read` / `memory.write` / `memory.rename` / `memory.delete` / `memory.onboarding` (FR-10, T-20.2).
    fn handle_memory_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        use mcp_studio_storage::memories::{self, MemoryError, ProjectMemory};

        let map_mem_err = |e: MemoryError| match e {
            MemoryError::InvalidName => ToolFailure::new("invalid_memory_name", e.to_string()),
            MemoryError::InvalidScope => ToolFailure::new("invalid_memory_scope", e.to_string()),
            MemoryError::ReadOnly => ToolFailure::new("memory_read_only", e.to_string()),
            MemoryError::Duplicate => ToolFailure::new("memory_exists", e.to_string()),
            MemoryError::NotFound => ToolFailure::new("memory_not_found", e.to_string()),
            MemoryError::Db(m) => ToolFailure::new("db_error", m),
        };
        let mem_json = |m: &ProjectMemory| {
            json!({
                "id": m.id,
                "scope": m.scope,
                "name": m.name,
                "ref": m.mem_ref(),
                "content": m.content,
                "read_only": m.read_only,
                "ignored": m.ignored,
                "created_at": m.created_at,
                "updated_at": m.updated_at,
            })
        };
        let require_delegation = || -> Result<(), ToolFailure> {
            let delegated = match session_id {
                Some(sid) => {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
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
                    "knowledge_write_not_delegated",
                    "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                ));
            }
            Ok(())
        };

        match tool {
            "memory.list" => {
                let scope = args.get("scope").and_then(|v| v.as_str());
                let topic = args.get("topic").and_then(|v| v.as_str());
                let include_ignored = args
                    .get("include_ignored")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let conn = mcp_studio_core::lock(&self.db);
                let items =
                    memories::list(conn.conn(), workspace_id, scope, topic, include_ignored)
                        .map_err(map_mem_err)?;
                let onboarding =
                    memories::get_onboarding(conn.conn(), workspace_id).map_err(map_mem_err)?;
                let list: Vec<Value> = items
                    .iter()
                    .map(|m| {
                        json!({
                            "id": m.id,
                            "scope": m.scope,
                            "name": m.name,
                            "ref": m.mem_ref(),
                            "read_only": m.read_only,
                            "ignored": m.ignored,
                            "updated_at": m.updated_at,
                        })
                    })
                    .collect();
                Ok(json!({
                    "memories": list,
                    "count": list.len(),
                    "onboarding_completed": onboarding.is_some(),
                }))
            }
            "memory.read" => {
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let found = memories::read(conn.conn(), workspace_id, &scope, &name)
                    .map_err(map_mem_err)?
                    .ok_or_else(|| ToolFailure::new("memory_not_found", "memory not found"))?;
                Ok(json!({ "memory": mem_json(&found) }))
            }
            "memory.write" => {
                require_delegation()?;
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let saved = memories::write(
                    conn.conn(),
                    workspace_id,
                    &scope,
                    &name,
                    content,
                    false,
                    now,
                )
                .map_err(map_mem_err)?;
                Ok(json!({ "memory": mem_json(&saved) }))
            }
            "memory.rename" => {
                require_delegation()?;
                let raw_old = args
                    .get("old_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
                let raw_new = args
                    .get("new_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
                let old_scope_opt = args.get("old_scope").and_then(|v| v.as_str());
                let new_scope_opt = args
                    .get("new_scope")
                    .and_then(|v| v.as_str())
                    .or(old_scope_opt);
                let (old_scope, old_name) =
                    memories::normalize_scope_and_name(old_scope_opt, raw_old)
                        .map_err(map_mem_err)?;
                let (new_scope, new_name) =
                    memories::normalize_scope_and_name(new_scope_opt, raw_new)
                        .map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let rep = memories::rename(
                    conn.conn(),
                    workspace_id,
                    &old_scope,
                    &old_name,
                    &new_scope,
                    &new_name,
                    now,
                )
                .map_err(map_mem_err)?;
                Ok(json!({
                    "memory": mem_json(&rep.memory),
                    "updated_references": rep.updated_references,
                    "skipped_read_only": rep.skipped_read_only,
                }))
            }
            "memory.delete" => {
                require_delegation()?;
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let deleted = memories::delete(conn.conn(), workspace_id, &scope, &name, false)
                    .map_err(map_mem_err)?;
                if !deleted {
                    return Err(ToolFailure::new("memory_not_found", "memory not found"));
                }
                Ok(json!({ "deleted": true, "scope": scope, "name": name }))
            }
            "memory.onboarding" => {
                require_delegation()?;
                let summary_arg = args.get("summary").and_then(|v| v.as_str());
                let conn = mcp_studio_core::lock(&self.db);
                if let Some(existing) =
                    memories::get_onboarding(conn.conn(), workspace_id).map_err(map_mem_err)?
                {
                    let parsed: Value =
                        serde_json::from_str(&existing.summary_json).unwrap_or_else(|_| json!({}));
                    return Ok(json!({
                        "already_completed": true,
                        "completed_at": existing.completed_at,
                        "summary": parsed,
                    }));
                }

                let detected = workspace_project_dir(conn.conn(), workspace_id)
                    .and_then(|dir| mcp_studio_core::policy::detect_project_stack(&dir).ok());
                let summary_val = json!({
                    "notes": summary_arg.unwrap_or(""),
                    "detected_stack": detected,
                });
                let summary_json =
                    serde_json::to_string(&summary_val).unwrap_or_else(|_| "{}".into());
                let (record, newly_completed) = memories::mark_onboarding_completed(
                    conn.conn(),
                    workspace_id,
                    &summary_json,
                    now,
                )
                .map_err(map_mem_err)?;

                // Write initial `onboarding` project memory if it does not already exist.
                if newly_completed
                    && memories::read(
                        conn.conn(),
                        workspace_id,
                        memories::SCOPE_PROJECT,
                        "onboarding",
                    )
                    .map_err(map_mem_err)?
                    .is_none()
                {
                    let body = if let Some(s) = summary_arg.filter(|s| !s.trim().is_empty()) {
                        s.to_string()
                    } else {
                        format!(
                            "# Project Onboarding

Recorded automatically.

```json
{}
```
",
                            serde_json::to_string_pretty(&summary_val)
                                .unwrap_or_else(|_| "{}".into())
                        )
                    };
                    memories::write(
                        conn.conn(),
                        workspace_id,
                        memories::SCOPE_PROJECT,
                        "onboarding",
                        &body,
                        false,
                        now,
                    )
                    .map_err(|e| {
                        ToolFailure::new(
                            "db_error",
                            format!("failed to persist onboarding memory: {e}"),
                        )
                    })?;
                }

                Ok(json!({
                    "already_completed": !newly_completed,
                    "completed_at": record.completed_at,
                    "summary": summary_val,
                }))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown memory tool")),
        }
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
        repo::pending_notices(conn.conn(), workspace_id, &owned)
            .unwrap_or_default()
            .iter()
            .map(notice_json)
            .collect()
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
    let (proj_dir_opt, knowledge_dir, changes_since_audit) = {
        let conn = mcp_studio_core::lock(&rt.db);
        (
            workspace_project_dir(conn.conn(), workspace_id),
            workspace_knowledge_dir(conn.conn(), workspace_id),
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), workspace_id)
                .unwrap_or(0),
        )
    };
    if let Some(dir) = proj_dir_opt
        && let Ok(Some(proj)) = crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
        && proj
            .audit_cadence
            .is_due(changes_since_audit, proj.audit_every_n)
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
        other => ToolFailure::new("ticket_error", other.to_string()),
    }
}

pub(crate) fn validate_bugfix_manifest_targets(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
    targets: &[domain::FileTarget],
    ignored_paths: &[String],
    symbol_source_mode: &str,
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

// ---------------------------------------------------------------------------
// Batch output piping, rich filtering, aggregation, fan-out & conditions
// (`T-15.5`, `AUD-15`, `AUD-16`)
// ---------------------------------------------------------------------------

enum BatchPathSeg {
    Key(String),
    Index(usize),
    Each,
}

struct BatchLoopCtx<'a> {
    alias: &'a str,
    item: &'a Value,
    index: usize,
}

fn parse_batch_path(raw: &str) -> Result<Vec<BatchPathSeg>, String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() {
            return Err(format!("empty segment in path '{raw}'"));
        }
        let mut rest = part;
        if let Some(br_idx) = rest.find('[') {
            let key = &rest[..br_idx];
            if !key.is_empty() {
                segs.push(BatchPathSeg::Key(key.to_string()));
            }
            rest = &rest[br_idx..];
            while !rest.is_empty() {
                if !rest.starts_with('[') {
                    return Err(format!("invalid bracket syntax in path '{raw}'"));
                }
                let Some(close_idx) = rest.find(']') else {
                    return Err(format!("unclosed '[' in path '{raw}'"));
                };
                let inner = rest[1..close_idx].trim();
                if inner.is_empty() {
                    segs.push(BatchPathSeg::Each);
                } else {
                    let idx: usize = inner
                        .parse()
                        .map_err(|_| format!("invalid array index '[{inner}]' in path '{raw}'"))?;
                    segs.push(BatchPathSeg::Index(idx));
                }
                rest = &rest[close_idx + 1..];
            }
        } else {
            segs.push(BatchPathSeg::Key(part.to_string()));
        }
    }
    Ok(segs)
}

fn extract_batch_path_opt(root: &Value, subpath: &str) -> Result<Option<Value>, String> {
    let segs = parse_batch_path(subpath)?;
    let mut cur = root;
    for seg in &segs {
        match seg {
            BatchPathSeg::Key(k) => {
                let Some(next) = cur.get(k.as_str()) else {
                    return Ok(None);
                };
                cur = next;
            }
            BatchPathSeg::Index(i) => {
                let Some(next) = cur.as_array().and_then(|a| a.get(*i)) else {
                    return Ok(None);
                };
                cur = next;
            }
            BatchPathSeg::Each => {
                return Err("wildcard '[]' is not valid in scalar path lookup".to_string());
            }
        }
    }
    Ok(Some(cur.clone()))
}

fn resolve_batch_ref_with_loop(
    expr: &str,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    loop_ctx: Option<&BatchLoopCtx<'_>>,
    step_idx: usize,
    allow_missing: bool,
) -> Result<Option<Value>, ToolFailure> {
    let index_val;
    let (root_val, subpath) = if let Some(ctx) = loop_ctx
        && (expr == "index"
            || expr == ctx.alias
            || expr.starts_with(&format!("{}.", ctx.alias))
            || expr.starts_with(&format!("{}[", ctx.alias)))
    {
        if expr == "index" {
            index_val = json!(ctx.index);
            (&index_val, "")
        } else {
            let tail = &expr[ctx.alias.len()..];
            (ctx.item, tail.strip_prefix('.').unwrap_or(tail))
        }
    } else if let Some(rest) = expr.strip_prefix("prev") {
        if step_idx == 0 {
            return Err(ToolFailure::new(
                "invalid_params",
                "step 0 cannot reference '$prev'",
            ));
        }
        let sub = rest.strip_prefix('.').unwrap_or(rest);
        (prev_result, sub)
    } else if let Some(rest) = expr.strip_prefix("step.") {
        let (id_part, sub) = match rest.find(['.', '[']) {
            Some(pos) => {
                let id = &rest[..pos];
                let tail = &rest[pos..];
                (id, tail.strip_prefix('.').unwrap_or(tail))
            }
            None => (rest, ""),
        };
        if id_part.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} has empty step reference '${expr}'"),
            ));
        }
        let target = step_outputs.get(id_part).ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} references unknown or future step '{id_part}'"),
            )
        })?;
        (target, sub)
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid batch reference '${expr}'"),
        ));
    };

    let segs = parse_batch_path(subpath).map_err(|e| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} invalid reference '${expr}': {e}"),
        )
    })?;
    let mut cur = root_val;
    for seg in &segs {
        match seg {
            BatchPathSeg::Key(k) => match cur.get(k.as_str()) {
                Some(next) => cur = next,
                None if allow_missing => return Ok(None),
                None => {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}': missing field '{k}'"),
                    ));
                }
            },
            BatchPathSeg::Index(i) => match cur.as_array().and_then(|a| a.get(*i)) {
                Some(next) => cur = next,
                None if allow_missing => return Ok(None),
                None => {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}': index [{i}] out of bounds"),
                    ));
                }
            },
            BatchPathSeg::Each => {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {step_idx} reference '${expr}': wildcard '[]' is only valid in 'project', not '$step' argument references"
                    ),
                ));
            }
        }
    }
    Ok(Some(cur.clone()))
}

fn resolve_batch_ref(
    expr: &str,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, false)?.ok_or_else(
        || {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} reference '${expr}' resolved to nothing"),
            )
        },
    )
}

fn is_batch_ref_expr(expr: &str, loop_ctx: Option<&BatchLoopCtx<'_>>) -> bool {
    if expr == "prev"
        || expr.starts_with("prev.")
        || expr.starts_with("prev[")
        || expr.starts_with("step.")
    {
        return true;
    }
    if let Some(ctx) = loop_ctx {
        return expr == "index"
            || expr == ctx.alias
            || expr.starts_with(&format!("{}.", ctx.alias))
            || expr.starts_with(&format!("{}[", ctx.alias));
    }
    false
}

fn value_to_inline_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn interpolate_batch_value(
    val: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    interpolate_batch_value_with_loop(val, step_outputs, prev_result, None, step_idx)
}

fn interpolate_batch_value_with_loop(
    val: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    loop_ctx: Option<&BatchLoopCtx<'_>>,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    interpolate_batch_value_with_loop(
                        v,
                        step_outputs,
                        prev_result,
                        loop_ctx,
                        step_idx,
                    )?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(interpolate_batch_value_with_loop(
                    item,
                    step_outputs,
                    prev_result,
                    loop_ctx,
                    step_idx,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(expr) = trimmed.strip_prefix('$')
                && is_batch_ref_expr(expr, loop_ctx)
            {
                return resolve_batch_ref_with_loop(
                    expr,
                    step_outputs,
                    prev_result,
                    loop_ctx,
                    step_idx,
                    false,
                )?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}' resolved to nothing"),
                    )
                });
            }
            if !s.contains("${") {
                return Ok(Value::String(s.clone()));
            }
            let mut rendered = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                rendered.push_str(&rest[..start]);
                let after = &rest[start + 2..];
                let Some(end) = after.find('}') else {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} has unclosed '${{' template in '{s}'"),
                    ));
                };
                let expr = after[..end].trim();
                if is_batch_ref_expr(expr, loop_ctx) {
                    let resolved = resolve_batch_ref_with_loop(
                        expr,
                        step_outputs,
                        prev_result,
                        loop_ctx,
                        step_idx,
                        false,
                    )?
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("step {step_idx} reference '${expr}' resolved to nothing"),
                        )
                    })?;
                    rendered.push_str(&value_to_inline_string(&resolved));
                } else {
                    rendered.push_str("${");
                    rendered.push_str(&after[..end]);
                    rendered.push('}');
                }
                rest = &after[end + 1..];
            }
            rendered.push_str(rest);
            Ok(Value::String(rendered))
        }
        other => Ok(other.clone()),
    }
}

fn resolve_batch_for_each_items(
    spec: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
    max_fanout: usize,
) -> Result<Vec<Value>, ToolFailure> {
    let resolved = match spec {
        Value::Array(arr) => Value::Array(arr.clone()),
        Value::String(s) => {
            let trimmed = s.trim();
            let Some(expr) = trimmed.strip_prefix('$') else {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {step_idx} for_each string must be a '$step.<id>.<path>' or '$prev' reference"
                    ),
                ));
            };
            resolve_batch_ref(expr, step_outputs, prev_result, step_idx)?
        }
        _ => {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} for_each must be an array or '$step'/'$prev' reference"),
            ));
        }
    };
    let Some(items) = resolved.as_array() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} for_each target did not resolve to an array"),
        ));
    };
    if items.len() > max_fanout {
        return Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} for_each exceeds maximum fan-out of {max_fanout} items (got {})",
                items.len()
            ),
        ));
    }
    Ok(items.clone())
}

fn compile_capture_where_predicates(
    raw: Option<&Value>,
) -> Result<Vec<(String, CompiledBatchPred)>, ToolFailure> {
    let Some(v) = raw else {
        return Ok(Vec::new());
    };
    let Some(map) = v.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            "'where' must be an object mapping capture names to match predicates",
        ));
    };
    let mut out = Vec::with_capacity(map.len());
    for (k, spec) in map {
        let clean = k.trim().trim_start_matches('@');
        if clean.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                "where capture key cannot be empty",
            ));
        }
        let pred = compile_batch_predicate(spec, &format!("symbol.transform where['{clean}']"))?;
        out.push((clean.to_string(), pred));
    }
    Ok(out)
}

fn eval_capture_where(
    preds: &[(String, CompiledBatchPred)],
    captures: &std::collections::BTreeMap<String, String>,
) -> bool {
    preds.iter().all(|(key, pred)| {
        let val = captures.get(key).map(|s| Value::String(s.clone()));
        eval_compiled_pred(pred, val.as_ref())
    })
}

fn parse_projection_paths(raw: Option<&Value>) -> Result<Option<Vec<String>>, ToolFailure> {
    let Some(v) = raw else {
        return Ok(None);
    };
    let arr = v.as_array().ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            "project must be an array of field path strings",
        )
    })?;
    let mut paths = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "project entries must be non-empty field path strings",
                )
            })?;
        parse_batch_path(s).map_err(|e| ToolFailure::new("invalid_params", e))?;
        paths.push(s.to_string());
    }
    Ok(Some(paths))
}

enum CompiledBatchPred {
    Equals(Value),
    Operators(Vec<BatchOpClause>),
}

enum BatchOpClause {
    Eq(Value),
    Ne(Value),
    Contains(Value),
    Regex(regex::Regex),
    In(Vec<Value>),
    Gt(Value),
    Gte(Value),
    Lt(Value),
    Lte(Value),
    Exists(bool),
}

const BATCH_PRED_OP_KEYS: &[&str] = &[
    "eq", "ne", "contains", "regex", "in", "gt", "gte", "lt", "lte", "exists",
];

fn compile_batch_predicate(spec: &Value, context: &str) -> Result<CompiledBatchPred, ToolFailure> {
    if let Some(map) = spec.as_object()
        && !map.is_empty()
        && map.keys().all(|k| BATCH_PRED_OP_KEYS.contains(&k.as_str()))
    {
        let mut clauses = Vec::with_capacity(map.len());
        for (op, arg) in map {
            match op.as_str() {
                "eq" => clauses.push(BatchOpClause::Eq(arg.clone())),
                "ne" => clauses.push(BatchOpClause::Ne(arg.clone())),
                "contains" => clauses.push(BatchOpClause::Contains(arg.clone())),
                "regex" => {
                    let pat = arg.as_str().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'regex' operator requires a string pattern"),
                        )
                    })?;
                    let re = regex::RegexBuilder::new(pat)
                        .size_limit(256 * 1024)
                        .build()
                        .map_err(|e| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("{context}: invalid regex '{pat}': {e}"),
                            )
                        })?;
                    clauses.push(BatchOpClause::Regex(re));
                }
                "in" => {
                    let list = arg.as_array().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'in' operator requires an array"),
                        )
                    })?;
                    clauses.push(BatchOpClause::In(list.clone()));
                }
                "gt" => clauses.push(BatchOpClause::Gt(arg.clone())),
                "gte" => clauses.push(BatchOpClause::Gte(arg.clone())),
                "lt" => clauses.push(BatchOpClause::Lt(arg.clone())),
                "lte" => clauses.push(BatchOpClause::Lte(arg.clone())),
                "exists" => {
                    let flag = arg.as_bool().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'exists' operator requires a boolean"),
                        )
                    })?;
                    clauses.push(BatchOpClause::Exists(flag));
                }
                _ => {}
            }
        }
        return Ok(CompiledBatchPred::Operators(clauses));
    }
    Ok(CompiledBatchPred::Equals(spec.clone()))
}

fn compare_json_scalars(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    if let (Some(na), Some(nb)) = (a.as_f64(), b.as_f64()) {
        return na.partial_cmp(&nb);
    }
    if let (Some(sa), Some(sb)) = (a.as_str(), b.as_str()) {
        return Some(sa.cmp(sb));
    }
    if let (Some(ba), Some(bb)) = (a.as_bool(), b.as_bool()) {
        return Some(ba.cmp(&bb));
    }
    None
}

fn eval_compiled_pred(pred: &CompiledBatchPred, actual: Option<&Value>) -> bool {
    match pred {
        CompiledBatchPred::Equals(expected) => actual.is_some_and(|v| v == expected),
        CompiledBatchPred::Operators(clauses) => clauses.iter().all(|clause| match clause {
            BatchOpClause::Exists(want) => {
                let present = actual.is_some_and(|v| !v.is_null());
                present == *want
            }
            BatchOpClause::Eq(expected) => actual.is_some_and(|v| v == expected),
            BatchOpClause::Ne(expected) => actual.is_none_or(|v| v != expected),
            BatchOpClause::Contains(needle) => match actual {
                Some(Value::String(text)) => needle.as_str().is_some_and(|sub| text.contains(sub)),
                Some(Value::Array(arr)) => arr.iter().any(|el| el == needle),
                _ => false,
            },
            BatchOpClause::Regex(re) => actual
                .and_then(|v| v.as_str())
                .is_some_and(|text| re.is_match(text)),
            BatchOpClause::In(list) => actual.is_some_and(|v| list.iter().any(|item| item == v)),
            BatchOpClause::Gt(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| ord == std::cmp::Ordering::Greater),
            BatchOpClause::Gte(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| {
                    matches!(ord, std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                }),
            BatchOpClause::Lt(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| ord == std::cmp::Ordering::Less),
            BatchOpClause::Lte(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| {
                    matches!(ord, std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                }),
        }),
    }
}

fn is_json_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn eval_batch_when(
    when_spec: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<bool, ToolFailure> {
    let Some(obj) = when_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} 'when' condition must be an object"),
        ));
    };
    if let Some(all_arr) = obj.get("all").and_then(|v| v.as_array()) {
        for sub in all_arr {
            if !eval_batch_when(sub, step_outputs, prev_result, step_idx)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if let Some(any_arr) = obj.get("any").and_then(|v| v.as_array()) {
        for sub in any_arr {
            if eval_batch_when(sub, step_outputs, prev_result, step_idx)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let Some(not_sub) = obj.get("not") {
        return Ok(!eval_batch_when(
            not_sub,
            step_outputs,
            prev_result,
            step_idx,
        )?);
    }

    // Shorthand: { "exists": "$step.scan.symbol" } or { "truthy": "$step.scan.found" }
    if obj.len() == 1
        && let Some(ref_str) = obj.get("exists").and_then(|v| v.as_str())
    {
        let expr = ref_str.trim().strip_prefix('$').ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} when.exists string must start with '$'"),
            )
        })?;
        let resolved =
            resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;
        return Ok(resolved.is_some_and(|v| !v.is_null()));
    }
    if obj.len() == 1
        && let Some(ref_str) = obj.get("truthy").and_then(|v| v.as_str())
    {
        let expr = ref_str.trim().strip_prefix('$').ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} when.truthy string must start with '$'"),
            )
        })?;
        let resolved =
            resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;
        return Ok(is_json_truthy(resolved.as_ref()));
    }

    let ref_raw = obj.get("ref").and_then(|v| v.as_str()).ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} 'when' requires 'ref' (e.g. '$step.<id>.<path>') or combinator ('all'/'any'/'not')"),
        )
    })?;
    let expr = ref_raw.trim().strip_prefix('$').ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} when.ref must start with '$step.' or '$prev'"),
        )
    })?;
    let resolved =
        resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;

    if let Some(truthy_want) = obj.get("truthy").and_then(|v| v.as_bool()) {
        return Ok(is_json_truthy(resolved.as_ref()) == truthy_want);
    }

    let mut op_map = serde_json::Map::new();
    for (k, v) in obj {
        if k == "ref" || k == "truthy" {
            continue;
        }
        if !BATCH_PRED_OP_KEYS.contains(&k.as_str()) {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} unsupported 'when' operator '{k}'"),
            ));
        }
        op_map.insert(k.clone(), v.clone());
    }
    if op_map.is_empty() {
        return Ok(is_json_truthy(resolved.as_ref()));
    }
    let pred = compile_batch_predicate(&Value::Object(op_map), &format!("step {step_idx} when"))?;
    Ok(eval_compiled_pred(&pred, resolved.as_ref()))
}

fn apply_batch_filter(
    val: Value,
    filter_spec: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    let Some(fobj) = filter_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} filter must be an object"),
        ));
    };
    let field_opt = fobj
        .get("field")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let where_map = fobj.get("where").and_then(|v| v.as_object());
    let limit_opt = fobj
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let mut compiled_conds: Vec<(String, CompiledBatchPred)> = Vec::new();
    if let Some(conds) = where_map {
        compiled_conds.reserve(conds.len());
        for (path, expected) in conds {
            parse_batch_path(path).map_err(|e| {
                ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} invalid filter path '{path}': {e}"),
                )
            })?;
            let pred = compile_batch_predicate(
                expected,
                &format!("step {step_idx} filter.where['{path}']"),
            )?;
            compiled_conds.push((path.clone(), pred));
        }
    }

    let filter_slice = |items: &[Value]| -> Result<Vec<Value>, ToolFailure> {
        let mut matched: Vec<Value> = Vec::new();
        for item in items {
            let mut ok = true;
            for (path, pred) in &compiled_conds {
                let actual = extract_batch_path_opt(item, path).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} filter path '{path}': {e}"),
                    )
                })?;
                if !eval_compiled_pred(pred, actual.as_ref()) {
                    ok = false;
                    break;
                }
            }
            if ok {
                matched.push(item.clone());
                if let Some(lim) = limit_opt
                    && matched.len() >= lim
                {
                    break;
                }
            }
        }
        Ok(matched)
    };

    if let Some(field) = field_opt {
        let mut out = val;
        let Some(obj) = out.as_object_mut() else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} filter field '{field}' requires an object result"),
            ));
        };
        let Some(arr) = obj.get(field).and_then(|v| v.as_array()) else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} filter field '{field}' is not an array"),
            ));
        };
        let filtered = filter_slice(arr)?;
        let new_len = filtered.len();
        obj.insert(field.to_string(), Value::Array(filtered));
        if obj.contains_key("total") {
            obj.insert("total".to_string(), json!(new_len));
        }
        Ok(out)
    } else if let Some(arr) = val.as_array() {
        Ok(Value::Array(filter_slice(arr)?))
    } else {
        Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} filter requires 'field' when result is not an array"),
        ))
    }
}

fn apply_batch_aggregate(
    val: Value,
    agg_spec: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    let Some(aobj) = agg_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} aggregate must be an object"),
        ));
    };
    let field_opt = aobj
        .get("field")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit_opt = aobj
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let (op, by_opt) = if let Some(op_str) = aobj.get("op").and_then(|v| v.as_str()) {
        let by = aobj
            .get("by")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (op_str.trim().to_string(), by)
    } else if aobj.get("count").and_then(|v| v.as_bool()) == Some(true) {
        ("count".to_string(), None)
    } else if let Some(by) = aobj.get("group_by").and_then(|v| v.as_str()) {
        ("group_by".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("distinct").and_then(|v| v.as_str()) {
        ("distinct".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("sort_by").and_then(|v| v.as_str()) {
        ("sort_by".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("pluck").and_then(|v| v.as_str()) {
        ("pluck".to_string(), Some(by.trim().to_string()))
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} aggregate requires 'op' ('count' | 'group_by' | 'distinct' | 'sort_by' | 'pluck')"
            ),
        ));
    };

    let target_items: Vec<Value> = if let Some(field) = field_opt {
        let extracted = extract_batch_path_opt(&val, field).map_err(|e| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate field '{field}': {e}"),
            )
        })?;
        let Some(arr) = extracted.as_ref().and_then(|v| v.as_array()) else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate field '{field}' is not an array"),
            ));
        };
        arr.clone()
    } else if let Some(arr) = val.as_array() {
        arr.clone()
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} aggregate requires 'field' when result is not an array"),
        ));
    };

    let require_by = || -> Result<&str, ToolFailure> {
        by_opt.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate op '{op}' requires non-empty 'by' field path"),
            )
        })
    };

    match op.as_str() {
        "count" => Ok(json!({ "count": target_items.len() })),
        "group_by" => {
            let by = require_by()?;
            let mode = aobj.get("mode").and_then(|v| v.as_str()).unwrap_or("count");
            if mode != "count" && mode != "items" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} group_by mode must be 'count' or 'items'"),
                ));
            }
            let mut grouped: std::collections::BTreeMap<String, Vec<Value>> =
                std::collections::BTreeMap::new();
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} group_by path '{by}': {e}"),
                    )
                })?;
                let key = match extracted {
                    None | Some(Value::Null) => "null".to_string(),
                    Some(Value::String(s)) => s,
                    Some(other) => value_to_inline_string(&other),
                };
                grouped.entry(key).or_default().push(item.clone());
            }
            let total_groups = grouped.len();
            let mut groups_map = serde_json::Map::new();
            for (k, items) in grouped.into_iter().take(limit_opt.unwrap_or(usize::MAX)) {
                if mode == "items" {
                    groups_map.insert(k, Value::Array(items));
                } else {
                    groups_map.insert(k, json!(items.len()));
                }
            }
            Ok(json!({
                "groups": Value::Object(groups_map),
                "total_groups": total_groups,
                "total_items": target_items.len(),
            }))
        }
        "distinct" => {
            let by = require_by()?;
            let mut unique: Vec<Value> = Vec::new();
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} distinct path '{by}': {e}"),
                    )
                })?;
                let Some(v) = extracted.filter(|v| !v.is_null()) else {
                    continue;
                };
                if !unique.iter().any(|existing| existing == &v) {
                    unique.push(v);
                    if let Some(lim) = limit_opt
                        && unique.len() >= lim
                    {
                        break;
                    }
                }
            }
            let count = unique.len();
            Ok(json!({
                "values": Value::Array(unique),
                "count": count,
            }))
        }
        "sort_by" => {
            let by = require_by()?;
            let order = aobj.get("order").and_then(|v| v.as_str()).unwrap_or("asc");
            if order != "asc" && order != "desc" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} sort_by order must be 'asc' or 'desc'"),
                ));
            }
            let mut keyed: Vec<(Option<Value>, Value)> = Vec::with_capacity(target_items.len());
            for item in target_items {
                let k = extract_batch_path_opt(&item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} sort_by path '{by}': {e}"),
                    )
                })?;
                keyed.push((k, item));
            }
            keyed.sort_by(|(ka, _), (kb, _)| {
                let ord = match (ka, kb) {
                    (None, None) | (Some(Value::Null), Some(Value::Null)) => {
                        std::cmp::Ordering::Equal
                    }
                    (None | Some(Value::Null), _) => std::cmp::Ordering::Greater,
                    (_, None | Some(Value::Null)) => std::cmp::Ordering::Less,
                    (Some(a), Some(b)) => compare_json_scalars(a, b).unwrap_or_else(|| {
                        value_to_inline_string(a).cmp(&value_to_inline_string(b))
                    }),
                };
                if order == "desc" { ord.reverse() } else { ord }
            });
            let mut sorted: Vec<Value> = keyed.into_iter().map(|(_, item)| item).collect();
            if let Some(lim) = limit_opt {
                sorted.truncate(lim);
            }
            if let Some(field) = field_opt
                && !field.contains('.')
                && !field.contains('[')
            {
                let mut out = val;
                if let Some(obj) = out.as_object_mut() {
                    let new_len = sorted.len();
                    obj.insert(field.to_string(), Value::Array(sorted));
                    if obj.contains_key("total") {
                        obj.insert("total".to_string(), json!(new_len));
                    }
                    return Ok(out);
                }
            }
            Ok(Value::Array(sorted))
        }
        "pluck" => {
            let by = require_by()?;
            let mut plucked: Vec<Value> = Vec::with_capacity(target_items.len());
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} pluck path '{by}': {e}"),
                    )
                })?;
                plucked.push(extracted.unwrap_or(Value::Null));
                if let Some(lim) = limit_opt
                    && plucked.len() >= lim
                {
                    break;
                }
            }
            Ok(Value::Array(plucked))
        }
        other => Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} unsupported aggregate op '{other}' (expected count, group_by, distinct, sort_by, or pluck)"
            ),
        )),
    }
}

fn apply_batch_projection(val: &Value, paths: &[String]) -> Value {
    if let Some(arr) = val.as_array() {
        let projected_items: Vec<Value> = arr
            .iter()
            .map(|item| apply_batch_projection(item, paths))
            .collect();
        return Value::Array(projected_items);
    }
    let mut dst = Value::Object(serde_json::Map::new());
    for raw in paths {
        if let Ok(segs) = parse_batch_path(raw)
            && !segs.is_empty()
        {
            project_into(val, &mut dst, &segs);
        }
    }
    dst
}

fn project_into(src: &Value, dst: &mut Value, segs: &[BatchPathSeg]) {
    if segs.is_empty() {
        *dst = src.clone();
        return;
    }
    match &segs[0] {
        BatchPathSeg::Key(k) => {
            let Some(src_child) = src.get(k.as_str()) else {
                return;
            };
            if !dst.is_object() {
                *dst = Value::Object(serde_json::Map::new());
            }
            if let Some(map) = dst.as_object_mut() {
                let entry = map.entry(k.clone()).or_insert(Value::Null);
                project_into(src_child, entry, &segs[1..]);
            }
        }
        BatchPathSeg::Index(idx) => {
            let Some(src_arr) = src.as_array() else {
                return;
            };
            let Some(src_item) = src_arr.get(*idx) else {
                return;
            };
            if !dst.is_array() {
                *dst = Value::Array(Vec::new());
            }
            if let Some(dst_arr) = dst.as_array_mut() {
                while dst_arr.len() <= *idx {
                    dst_arr.push(Value::Null);
                }
                project_into(src_item, &mut dst_arr[*idx], &segs[1..]);
            }
        }
        BatchPathSeg::Each => {
            let Some(src_arr) = src.as_array() else {
                return;
            };
            if !dst.is_array() {
                *dst = Value::Array(vec![Value::Null; src_arr.len()]);
            }
            if let Some(dst_arr) = dst.as_array_mut() {
                while dst_arr.len() < src_arr.len() {
                    dst_arr.push(Value::Null);
                }
                for (i, src_item) in src_arr.iter().enumerate() {
                    project_into(src_item, &mut dst_arr[i], &segs[1..]);
                }
            }
        }
    }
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

        // 7. Expire T2 via claim_expires_at in the past + janitor tick -> T2 pending (expired),
        //    T3 cascaded to pending (reference pending), T2 buffer frozen.
        {
            let db = mcp_studio_core::lock(&rt.db);
            db.conn()
                .execute(
                    "UPDATE tickets SET claim_expires_at = 1 WHERE workspace_id = ?1 AND id = ?2",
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

        // Strict `symbol_source = "lsp"` returns an explicit error when no GDScript LSP binary is installed
        let strict_lsp_err = rt
            .call_in_workspace(
                &ws_id,
                "agent-1",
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
}
