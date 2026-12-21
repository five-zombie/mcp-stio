//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), ticket dispatcher
//! (T-1.5), live plan (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::policy::ToolPolicy;
use mcp_studio_core::queue::{Job, Queue, QueueConfig, ToolFailure};
#[cfg(test)]
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
#[cfg(test)]
use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
use mcp_studio_storage::tickets::TicketError;

mod agent_support;
mod assets;
mod batch;
mod catalog;
mod commands;
mod delegation;
mod disputes;
mod editor;
mod git;
pub mod groups;
mod jobs;
mod knowledge_memory;
mod manifest;
mod notices;
mod plans;
mod profile;
mod readonly;
mod sessions;
#[cfg(test)]
mod tests;
mod ticket_check;
mod ticket_lifecycle;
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

#[cfg(test)]
pub use catalog::call_agent;
pub(crate) use catalog::session_id_property_schema;
use catalog::tool_json;
pub use catalog::{
    TOOLS, ToolDef, call_agent_in_workspace_with_session, requires_ticket_create_delegation,
    tools_list_json_filtered,
};

#[cfg(test)]
use delegation::can_exec_lsp_conn;
use delegation::manifest_symbol_resolver;
pub use delegation::{QuotaCheckError, requires_lsp_exec_delegation};
pub(crate) use delegation::{
    can_knowledge_write_conn, can_ticket_create_conn, effective_lsp_allowed_conn,
};

use jobs::{job_snapshot_json, map_job_err};
pub use manifest::truncate_utf8_chars;
use manifest::{
    ensure_ticket_lock, path_in_scope, resolve_effective_file_targets, verify_ticket_holds_lock,
    workspace_knowledge_dir, workspace_project_dir,
};
pub(crate) use manifest::{normalize_ticket_knowledge_refs, validate_bugfix_manifest_targets};
#[cfg(test)]
pub use notices::pending_notices_for_workspace;
use notices::{notice_json, operator_note_json, ticket_owned_by};
pub use notices::{
    pending_notices_for_workspace_with_session, pending_operator_notes_for_workspace,
};
use ticket_check::ClaimPauseGuard;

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

        let ctx = ToolDispatchCtx {
            workspace_id,
            agent_id,
            session_id,
            args,
            now,
        };
        match tool {
            "ticket.create"
            | "ticket.claim"
            | "ticket.request"
            | "ticket.review_request"
            | "ticket.approve_request"
            | "ticket.reject_request"
            | "ticket.release_ownership"
            | "ticket.extend_claim"
            | "ticket.set_priority"
            | "ticket.release"
            | "ticket.list"
            | "ticket.history"
            | "ticket.contract"
            | "ticket.propose_contract_change"
            | "ticket.ref"
            | "ticket.read"
            | "ticket.notices"
            | "ticket.freeze"
            | "escalate_to_architect" => self.dispatch_ticket_tool(conn, tool, &ctx),
            "session.alias"
            | "session.set_manifest"
            | "session.set_env_report"
            | "session.reputation" => self.dispatch_session_tool(conn, tool, &ctx),
            "dispute.open"
            | "dispute.vote"
            | "dispute.list"
            | "dispute.resolve"
            | "dispute.disagree_and_commit" => self.dispatch_dispute_tool(conn, tool, &ctx),
            "job.start" | "job.status" | "job.log" | "job.cancel" | "job.list" => {
                self.dispatch_job_tool(conn, workspace_id, tool, agent_id, session_id, args)
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }
}

pub(super) struct ToolDispatchCtx<'a> {
    pub(super) workspace_id: &'a str,
    pub(super) agent_id: &'a str,
    pub(super) session_id: Option<&'a str>,
    pub(super) args: &'a Value,
    pub(super) now: i64,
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
