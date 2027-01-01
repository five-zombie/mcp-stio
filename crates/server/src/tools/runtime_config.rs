use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};

#[cfg(test)]
use mcp_studio_core::policy::ToolPolicy;
use mcp_studio_core::queue::{Job, Queue, QueueConfig, ToolFailure};

#[cfg(test)]
use super::DEV_PEPPER;
use super::{
    ContractEventHook, ControlEventHook, ControlReclaimHook, Metrics, QuotaCheckError, ToolRuntime,
    now_ms, workspace_project_dir,
};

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
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_governor(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
        master_key: mcp_studio_storage::secrets::MasterKey,
        trusted_dir_projects: Vec<PathBuf>,
        governor: Arc<mcp_studio_core::resources::ResourceGovernor>,
        read_pool: Option<Arc<mcp_studio_storage::read_pool::DbReadPool>>,
    ) -> Arc<ToolRuntime> {
        let rt = Arc::new(ToolRuntime {
            db: Mutex::new(db),
            read_pool,
            metrics: Metrics::default(),
            ws_metrics: Mutex::new(HashMap::new()),
            tool_policies: Mutex::new(HashMap::new()),
            job_command_policies: Mutex::new(HashMap::new()),
            quotas: Mutex::new(mcp_studio_core::policy::QuotaTracker::default()),
            session_guard: Mutex::new(mcp_studio_core::policy::SessionGuardTracker::default()),
            session_touch_cache: Mutex::new(super::sessions::SessionTouchCache::default()),
            workspace_meta_cache: Mutex::new(
                super::workspace_meta_cache::WorkspaceMetaCache::default(),
            ),
            quota_counters: Mutex::new(super::quota_counters::WorkspaceCounterCache::default()),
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
            srp_cache: Mutex::new(crate::virtual_editor::SrpFingerprintCache::default()),
            srp_reject_counts: Mutex::new(HashMap::new()),
            parity_reject_counts: Mutex::new(HashMap::new()),
            governor,
            control_reclaim_hook: Mutex::new(None),
            contract_event_hook: Mutex::new(None),
            control_event_hook: Mutex::new(None),
            symbol_info_budget: AtomicUsize::new(32_768),
            default_max_tool_answer_chars: AtomicUsize::new(32_768),
            ssrf_policy: Mutex::new(mcp_studio_core::proxy::SsrfPolicy::default()),
            agent_support_cache: Mutex::new(crate::agent_support::InstallationTokenCache::default()),
            agent_support_limiter: Mutex::new(
                crate::agent_support::AgentSupportRateLimiter::default(),
            ),
            #[cfg(test)]
            github_api_test_endpoint: Mutex::new(None),
            #[cfg(test)]
            bypass_commit_parity_for_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            web_test_env_override: Mutex::new(None),
            replay_policy: Mutex::new(mcp_studio_core::queue::ReplayPolicy::None),
            boot_replay: Mutex::new(None),
            phase_timers: Mutex::new(HashMap::new()),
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

    pub fn set_control_event_hook(&self, hook: ControlEventHook) {
        let mut slot = mcp_studio_core::lock(&self.control_event_hook);
        *slot = Some(hook);
    }

    pub fn emit_control_event(&self, event: &str, payload: Value) {
        let hook = mcp_studio_core::lock(&self.control_event_hook).clone();
        if let Some(cb) = hook {
            cb(event, payload);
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
        let touch_evicted = {
            let mut cache = mcp_studio_core::lock(&self.session_touch_cache);
            cache.reclaim(cache_level, now, allow_heavy)
        };
        freed_bytes = freed_bytes.saturating_add((touch_evicted as u64).saturating_mul(256));
        let meta_evicted = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            cache.reclaim(cache_level, allow_heavy)
        };
        freed_bytes = freed_bytes.saturating_add((meta_evicted as u64).saturating_mul(2_048));
        let counter_evicted = {
            let mut counters = mcp_studio_core::lock(&self.quota_counters);
            counters.reclaim(cache_level, allow_heavy)
        };
        freed_bytes = freed_bytes.saturating_add((counter_evicted as u64).saturating_mul(128));
        let srp_freed = {
            let mut cache = mcp_studio_core::lock(&self.srp_cache);
            cache.reclaim(cache_level, allow_heavy)
        };
        freed_bytes = freed_bytes.saturating_add(srp_freed);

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
            {
                let conn = mcp_studio_core::lock(&self.db);
                if let Ok(applied_kb) = conn.shrink_memory(target_kb) {
                    let reduced_kb = mcp_studio_storage::db::DEFAULT_SQLITE_CACHE_KB
                        .saturating_sub(applied_kb)
                        .max(0) as u64;
                    freed_bytes = freed_bytes.saturating_add(reduced_kb.saturating_mul(1024));
                }
            }
            if let Some(pool) = &self.read_pool {
                let (_shrunk, pool_freed) = pool.shrink_memory(target_kb);
                freed_bytes = freed_bytes.saturating_add(pool_freed);
            }
        }

        freed_bytes
    }

    /// Execute a read-only query against `read_pool` when configured, otherwise falling back
    /// to the single writer connection (test fixtures without a separate pool; `T-PERF.3.1`).
    pub fn with_reader<T>(&self, f: impl FnOnce(&mcp_studio_storage::db::Db) -> T) -> T {
        if let Some(pool) = &self.read_pool {
            pool.with_conn(f)
        } else {
            let db = crate::timing::lock_db_timed(&self.db);
            f(&db)
        }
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
    pub(super) fn estimate_workspace_file_bytes(&self, workspace_id: &str, args: &Value) -> u64 {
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
        match std::fs::metadata(dir.join(&safe_rel)) {
            Ok(meta) if meta.is_file() => meta.len().max(MIN_FILE_CLAIM_BYTES),
            Ok(_) => MIN_FILE_CLAIM_BYTES,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => MIN_FILE_CLAIM_BYTES,
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to inspect file metadata for memory claim estimate",
                        "workspace_id": workspace_id,
                        "path": safe_rel.to_string_lossy(),
                        "error": e.to_string(),
                    })
                );
                MIN_FILE_CLAIM_BYTES
            }
        }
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
            let db = crate::timing::lock_db_timed(&self.db);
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
        let cfg = self.cached_quotas(workspace_id).map_err(|e| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            QuotaCheckError::Db(ToolFailure::new(
                "db_error",
                format!("failed to load workspace quotas: {e}"),
            ))
        })?;
        let (daily_lookup, sym_lookup) = {
            let mut counters = mcp_studio_core::lock(&self.quota_counters);
            let d = if cfg.max_daily_tokens > 0 {
                counters.get_daily_tokens(workspace_id, &bucket)
            } else {
                (0, Some(0))
            };
            let s = if cfg.max_index_symbols > 0 {
                counters.get_symbol_count(workspace_id)
            } else {
                (0, Some(0))
            };
            (d, s)
        };
        let (daily_obs_epoch, cached_daily) = daily_lookup;
        let (sym_obs_epoch, cached_syms) = sym_lookup;
        let (daily_tokens, index_symbols) = if let (Some(d), Some(s)) = (cached_daily, cached_syms)
        {
            (d, s)
        } else {
            let (loaded_daily, loaded_syms) = {
                let db = crate::timing::lock_db_timed(&self.db);
                let d = if let Some(hit) = cached_daily {
                    hit
                } else {
                    mcp_studio_storage::workspaces::daily_tokens_used(
                        db.conn(),
                        workspace_id,
                        &bucket,
                    )
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        QuotaCheckError::Db(ToolFailure::new(
                            "db_error",
                            format!("failed to query workspace daily token usage: {e}"),
                        ))
                    })?
                };
                let s = if let Some(hit) = cached_syms {
                    hit
                } else {
                    mcp_studio_storage::workspaces::workspace_symbol_count(db.conn(), workspace_id)
                        .map_err(|e| {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            QuotaCheckError::Db(ToolFailure::new(
                                "db_error",
                                format!("failed to query workspace symbol count: {e}"),
                            ))
                        })?
                };
                (d, s)
            };
            let mut counters = mcp_studio_core::lock(&self.quota_counters);
            if cached_daily.is_none() {
                counters.seed_daily_tokens(workspace_id, &bucket, loaded_daily, daily_obs_epoch);
            }
            if cached_syms.is_none() {
                counters.seed_symbol_count(workspace_id, loaded_syms, sym_obs_epoch);
            }
            (loaded_daily, loaded_syms)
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
            let db = crate::timing::lock_db_timed(&self.db);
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
