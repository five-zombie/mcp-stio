use serde_json::json;

use mcp_studio_storage::tickets as repo;

use super::{JanitorFullTick, JanitorTickEvents, ToolRuntime};

impl ToolRuntime {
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
            let mut stmt = conn
                .conn()
                .prepare("SELECT workspace_id, id FROM tickets WHERE state = 'pending'")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            for row in rows {
                pairs.push(row.map_err(|e| e.to_string())?);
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
        // Outside `self.db` and `self.virtual_editor` locks: reclaim SRP cache & reap warm LSP sidecars.
        let srp_freed = {
            let allow_shrink =
                janitor_pressure_level >= mcp_studio_core::resources::PressureLevel::Contention;
            let mut cache = mcp_studio_core::lock(&self.srp_cache);
            cache.reclaim(janitor_pressure_level, allow_shrink)
        };
        if srp_freed > 0 {
            self.governor.budget().record_reclaim_event();
        }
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
}
