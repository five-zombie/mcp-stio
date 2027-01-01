use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::queue::{Job, QueueConfig, ToolFailure};
use mcp_studio_storage::tickets as repo;
#[cfg(test)]
use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
use mcp_studio_storage::tickets::TicketError;

use super::{
    ToolRuntime, now_ms, requires_lsp_exec_delegation, requires_ticket_create_delegation, short_id,
    ticket_owned_by,
};

struct PhaseTimerGuard<'a> {
    map: &'a std::sync::Mutex<
        std::collections::HashMap<String, (Arc<crate::timing::McpPhaseTimer>, std::time::Instant)>,
    >,
    call_id: String,
}

impl Drop for PhaseTimerGuard<'_> {
    fn drop(&mut self) {
        let mut timers = mcp_studio_core::lock(self.map);
        timers.remove(&self.call_id);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootReplaySummary {
    pub policy: mcp_studio_core::queue::ReplayPolicy,
    pub requeued: usize,
    pub abandoned: usize,
    pub exhausted: usize,
    pub recovered_at: i64,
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
    pub(super) async fn execute_sync(self: &Arc<Self>, job: Job) -> Result<Value, ToolFailure> {
        let timer_opt = {
            let mut timers = mcp_studio_core::lock(&self.phase_timers);
            timers.remove(&job.call_id)
        };
        if let Some((timer, enqueued_at)) = timer_opt {
            timer.add_queue_wait(enqueued_at.elapsed());
            crate::timing::scope_mcp_timer(Arc::clone(&timer), || {
                let exec_timer = Arc::clone(&timer);
                async move {
                    let _exec_span = exec_timer.span(crate::timing::McpPhaseTimer::add_exec);
                    self.execute_sync_inner(job).await
                }
            })
            .await
        } else {
            self.execute_sync_inner(job).await
        }
    }

    async fn execute_sync_inner(self: &Arc<Self>, job: Job) -> Result<Value, ToolFailure> {
        let now = now_ms();
        {
            let conn = crate::timing::lock_db_timed(&self.db);
            repo::mark_tool_call_running_atomic(conn.conn(), &job.call_id, now).map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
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
                } else if job.tool.starts_with("git.")
                    || job.tool.starts_with("gh.")
                    || job.tool.starts_with("web.")
                {
                    let rt = self.clone();
                    let ws_id = job.workspace_id.clone();
                    let tool = job.tool.clone();
                    let agent_id = job.agent_id.clone();
                    let sid = job.session_id.clone();
                    let args = job.args.clone();
                    let call_id = job.call_id.clone();
                    let blocking_timer = crate::timing::current_mcp_timer();
                    match tokio::task::spawn_blocking(move || {
                        if let Some(t) = blocking_timer {
                            crate::timing::scope_blocking_mcp_timer(t, || {
                                rt.dispatch_args(
                                    &ws_id,
                                    &tool,
                                    &agent_id,
                                    sid.as_deref(),
                                    &args,
                                    &call_id,
                                )
                            })
                        } else {
                            rt.dispatch_args(
                                &ws_id,
                                &tool,
                                &agent_id,
                                sid.as_deref(),
                                &args,
                                &call_id,
                            )
                        }
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => Err(ToolFailure::new(
                            "internal_error",
                            format!("blocking git/gh/web worker failed: {e}"),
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
                let conn = crate::timing::lock_db_timed(&self.db);
                // The tool result has already been executed — a failure to persist
                // the history must not change the agent's answer, but MUST be visible:
                // counted as persist_errors (NFR-4 alarm), not swallowed.
                if repo::finish_tool_call_atomic(
                    conn.conn(),
                    &job.call_id,
                    "succeeded",
                    None,
                    None,
                    now2,
                )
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
                let conn = crate::timing::lock_db_timed(&self.db);
                if repo::finish_tool_call_atomic(
                    conn.conn(),
                    &job.call_id,
                    state,
                    Some(&f.code),
                    Some(&f.code),
                    now2,
                )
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
                let conn = crate::timing::lock_db_timed(&self.db);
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

        // Persist + admission (`web.crawl` gets an 85_000 ms floor for its 70s crawl deadline).
        let deadline_at = super::web::effective_deadline_at(&tool, now, self.timeout_ms);
        let call_row = repo::ToolCall {
            id: call_id.clone(),
            workspace_id: workspace_id.into(),
            ticket_id: ticket_id.clone(),
            agent_id: Some(agent_id.to_string()),
            tool_name: tool.clone(),
            state: "queued".into(),
            idempotency_key,
            deadline_at: Some(deadline_at),
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
        };
        let payload_json = serde_json::to_string(&tool_args).unwrap_or_else(|_| "{}".into());
        let is_idempotent = mcp_studio_core::queue::is_tool_idempotent(&tool);
        {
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
            let conn = crate::timing::lock_db_timed(&self.db);
            repo::enqueue_tool_call_atomic(conn.conn(), &call_row, &dq).map_err(|e| match e {
                repo::ToolCallTxError::ToolCall(TicketError::Duplicate(_)) => ToolFailure::new(
                    "idempotency_conflict",
                    "idempotency_key is already used by another call that is still running",
                ),
                repo::ToolCallTxError::ToolCall(other) => {
                    ToolFailure::new("db_error", other.to_string())
                }
                repo::ToolCallTxError::Queue(q_err) => {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", q_err.to_string())
                }
                repo::ToolCallTxError::Savepoint(sp_err) => {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", sp_err.to_string())
                }
            })?;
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
            deadline_at,
        };
        let queue = self
            .queue
            .get()
            .ok_or_else(|| ToolFailure::new("queue_unavailable", "queue has not started"))?;
        let _phase_timer_guard = crate::timing::current_mcp_timer().map(|timer| {
            let mut timers = mcp_studio_core::lock(&self.phase_timers);
            timers.insert(job.call_id.clone(), (timer, std::time::Instant::now()));
            PhaseTimerGuard {
                map: &self.phase_timers,
                call_id: job.call_id.clone(),
            }
        });
        let rx = queue
            .submit(job)
            .map_err(|e| ToolFailure::new(e.code(), "backpressure: queue is full"))?;
        let res = rx
            .await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "worker is gone")));
        drop(_phase_timer_guard);
        let (error_code, ticket_reject_count) = match &res {
            Ok(_) => (None, None),
            Err(f) => {
                let reject_count = f.data.as_ref().and_then(|d| {
                    d.get("parity_reject_count")
                        .or_else(|| d.get("srp_reject_count"))
                        .and_then(|v| v.as_u64())
                });
                (Some(f.code.as_str()), reject_count)
            }
        };
        if let Some(sid) = session_id
            && let Some(err) = self.record_session_guard_outcome_with_code(
                workspace_id,
                sid,
                &tool_for_guard,
                args_hash,
                error_code,
                ticket_reject_count,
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

    #[allow(clippy::too_many_arguments)]
    pub fn record_session_guard_outcome_with_code(
        &self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        error_code: Option<&str>,
        ticket_reject_count: Option<u64>,
        now: i64,
    ) -> Option<ToolFailure> {
        let tripped = {
            let mut guard = mcp_studio_core::lock(&self.session_guard);
            guard.record_outcome_with_code(
                workspace_id,
                session_id,
                tool_name,
                args_hash,
                error_code,
                ticket_reject_count,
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
    pub(super) fn dispatch_args(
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
        let ws_sym_mode = self
            .cached_workspace(workspace_id)
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new(
                    "db_error",
                    format!("failed to load workspace symbol_source: {e}"),
                )
            })?
            .map(|w| w.symbol_source.clone());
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
            "ticket.claim" => {
                return self.handle_ticket_claim(workspace_id, agent_id, session_id, args, now);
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
            "symbol.list"
            | "symbol.find"
            | "symbol.references"
            | "symbol.hover"
            | "symbol.workspace_symbols" => {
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
            "web.fetch" | "web.crawl" => {
                return self.handle_web_tool(tool, args);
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

        let conn = crate::timing::lock_db_timed(&self.db);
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
            "ticket.request"
            | "ticket.review_request"
            | "ticket.approve_request"
            | "ticket.reject_request"
            | "ticket.release_ownership" => self.dispatch_ticket_request_tool(conn, tool, &ctx),
            "ticket.create"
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

pub(crate) struct ToolDispatchCtx<'a> {
    pub(super) workspace_id: &'a str,
    pub(super) agent_id: &'a str,
    pub(super) session_id: Option<&'a str>,
    pub(super) args: &'a Value,
    pub(super) now: i64,
}
