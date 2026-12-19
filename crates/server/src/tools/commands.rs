//! MCP tools for executing and monitoring Dashboard-registered workspace commands by alias.
//!
//! Security boundary:
//! - Agents CANNOT register, modify, or delete command definitions or pass arbitrary shell strings.
//! - Agents may only list (`cmd.list`), inspect (`cmd.status`), start/restart (`cmd.exec`),
//!   or terminate (`cmd.kill`) aliases configured by the operator in the Dashboard.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::commands::{
    CommandExecError, CommandRunStatus, CommandRuntimeSnapshot, StartWorkspaceCommandReq,
};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::commands as cmd_repo;
use mcp_studio_storage::tickets as ticket_repo;
use mcp_studio_storage::workspaces as ws_repo;

use super::{ToolRuntime, ticket_owned_by};

fn map_cmd_exec_err(e: CommandExecError) -> ToolFailure {
    match e {
        CommandExecError::AlreadyRunning(_) => ToolFailure::new("already_running", e.to_string()),
        CommandExecError::InvalidCommand(_) | CommandExecError::InvalidCwd(_) => {
            ToolFailure::new("invalid_config", e.to_string())
        }
        CommandExecError::SpawnFailed(_) => ToolFailure::new("spawn_failed", e.to_string()),
    }
}

impl ToolRuntime {
    /// Compute the combined tree + virtual-buffer state stamp for `(workspace_id, ticket_id)`
    /// without ever nesting `self.db` and `self.virtual_editor` locks.
    pub fn effective_ticket_tree_stamp(
        &self,
        workspace_id: &str,
        ticket_id: &str,
    ) -> Result<String, ToolFailure> {
        let buf_stamp = {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.ticket_dirty_stamp(workspace_id, ticket_id)
        };
        let db_stamp = {
            let conn = mcp_studio_core::lock(&self.db);
            cmd_repo::compute_workspace_tree_stamp(conn.conn(), workspace_id, ticket_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        Ok(format!("{db_stamp}:b{buf_stamp}"))
    }

    /// Bind `(workspace_id, alias)` to `ticket_ids` so command completion records verification evidence.
    pub fn bind_command_tickets(&self, workspace_id: &str, alias: &str, ticket_ids: Vec<String>) {
        if ticket_ids.is_empty() {
            return;
        }
        let mut guard = mcp_studio_core::lock(&self.active_command_tickets);
        guard.insert((workspace_id.to_string(), alias.to_string()), ticket_ids);
    }

    /// Persist verification evidence when a supervised command reaches a finished state (`finished_at_ms`).
    pub fn on_command_snapshot_updated(&self, snap: &CommandRuntimeSnapshot) {
        if snap.finished_at_ms.is_none()
            || !matches!(
                snap.status,
                CommandRunStatus::Succeeded | CommandRunStatus::Failed | CommandRunStatus::TimedOut
            )
        {
            return;
        }
        let ticket_ids = {
            let guard = mcp_studio_core::lock(&self.active_command_tickets);
            guard
                .get(&(snap.workspace_id.clone(), snap.alias.clone()))
                .cloned()
                .unwrap_or_default()
        };
        if ticket_ids.is_empty() {
            return;
        }
        self.record_snapshot_for_tickets(snap, &ticket_ids);
    }

    fn record_snapshot_for_tickets(&self, snap: &CommandRuntimeSnapshot, ticket_ids: &[String]) {
        let Some(ran_at) = snap.finished_at_ms else {
            return;
        };
        for tid in ticket_ids {
            let Ok(tree_stamp) = self.effective_ticket_tree_stamp(&snap.workspace_id, tid) else {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let conn = mcp_studio_core::lock(&self.db);
            let Ok(Some(cmd)) =
                cmd_repo::get_by_alias(conn.conn(), &snap.workspace_id, &snap.alias)
            else {
                continue;
            };
            if cmd_repo::record_ticket_verification(
                conn.conn(),
                &snap.workspace_id,
                tid,
                &cmd.id,
                &cmd.alias,
                snap.exit_code,
                &snap.output_tail,
                ran_at,
                &tree_stamp,
            )
            .is_err()
            {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Execute a Dashboard-registered bounded capability probe (`session.run_probe`, F40 / RFC #4).
    /// Agents may only reference registered `probe_id` / `probe_key` entries; raw commands are never accepted.
    pub(super) async fn handle_session_run_probe(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let sid = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolFailure::new(
                    "session_required",
                    "an active MCP session or body session-id is required to run a capability probe",
                )
            })?;
        let probe_id_arg = args
            .get("probe_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let probe_key_arg = args
            .get("probe_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if probe_id_arg.is_none() && probe_key_arg.is_none() {
            return Err(ToolFailure::new(
                "invalid_params",
                "probe_id or probe_key is required",
            ));
        }
        let model_entry_key = args
            .get("model_entry_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);

        let (ws_dir, probe, cmd) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = ws_repo::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            let probe = if let Some(pid) = probe_id_arg {
                mcp_studio_storage::probes::get_probe(conn.conn(), workspace_id, pid)
            } else {
                let pkey = probe_key_arg.unwrap_or("");
                mcp_studio_storage::probes::get_probe_by_key(conn.conn(), workspace_id, pkey)
            }
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
            .ok_or_else(|| {
                ToolFailure::new(
                    "not_found",
                    "capability probe is not registered in this workspace",
                )
            })?;
            let cmd = cmd_repo::get_by_id(conn.conn(), workspace_id, &probe.command_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "not_found",
                        "command bound to capability probe no longer exists",
                    )
                })?;
            (ws.project_dir, probe, cmd)
        };

        if !probe.enabled {
            return Err(ToolFailure::new(
                "policy_denied",
                format!("capability probe '{}' is disabled", probe.probe_key),
            ));
        }
        if !cmd.enabled {
            return Err(ToolFailure::new(
                "policy_denied",
                format!("command alias '{}' bound to probe is disabled", cmd.alias),
            ));
        }

        let cwd = crate::commands_api::resolve_command_cwd(
            &ws_dir,
            &cmd.cwd_rel,
            &self.trusted_dir_projects,
        )
        .map_err(|msg| ToolFailure::new("invalid_config", msg))?;

        let timeout_ms = cmd
            .timeout_ms
            .unwrap_or(mcp_studio_core::probes::DEFAULT_PROBE_TIMEOUT_MS as i64)
            .clamp(1_000, mcp_studio_storage::commands::MAX_COMMAND_TIMEOUT_MS);
        let wait_ms = args
            .get("wait_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(mcp_studio_core::probes::DEFAULT_PROBE_TIMEOUT_MS)
            .clamp(
                mcp_studio_core::commands::MIN_CMD_WAIT_MS,
                timeout_ms as u64,
            );

        self.commands
            .start(StartWorkspaceCommandReq {
                workspace_id: workspace_id.to_string(),
                alias: cmd.alias.clone(),
                command: cmd.command.clone(),
                cwd,
                is_service: false,
                timeout_ms: Some(timeout_ms),
                trigger: format!("probe:{sid}"),
                restart_if_running: true,
            })
            .await
            .map_err(map_cmd_exec_err)?;

        let snap = self.commands.wait(workspace_id, &cmd.alias, wait_ms).await;
        let passed = snap.status == CommandRunStatus::Succeeded && snap.exit_code == Some(0);
        let ran_at = snap.finished_at_ms.unwrap_or_else(super::now_ms);
        let raw_output = if let Some(ref err) = snap.error
            && snap.output_tail.is_empty()
        {
            err.clone()
        } else {
            snap.output_tail.clone()
        };

        let result = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::probes::record_probe_result(
                conn.conn(),
                workspace_id,
                &probe,
                sid,
                model_entry_key.as_deref(),
                snap.exit_code,
                passed,
                snap.elapsed_ms as i64,
                &raw_output,
                ran_at,
                Some(agent_id),
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };

        Ok(json!({
            "result_id": result.id,
            "probe_id": probe.id,
            "probe_key": probe.probe_key,
            "alias": cmd.alias,
            "session_id": sid,
            "model_entry_key": result.model_entry_key,
            "status": snap.status.as_str(),
            "exit_code": result.exit_code,
            "passed": result.passed,
            "elapsed_ms": result.elapsed_ms,
            "output_sha256": result.output_sha256,
            "output_tail": result.output_tail,
            "ran_at": result.ran_at,
            "expires_at": result.expires_at,
            "error": snap.error,
        }))
    }

    pub(super) fn handle_cmd_list(&self, workspace_id: &str) -> Result<Value, ToolFailure> {
        let cmds = {
            let conn = mcp_studio_core::lock(&self.db);
            cmd_repo::list(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let snaps = self.commands.workspace_snapshots(workspace_id);
        let items: Vec<Value> = cmds
            .iter()
            .map(|c| {
                let snap = snaps
                    .get(&c.alias)
                    .cloned()
                    .unwrap_or_else(|| CommandRuntimeSnapshot::idle(workspace_id, &c.alias));
                json!({
                    "alias": c.alias,
                    "mode": c.mode,
                    "cwd_rel": c.cwd_rel,
                    "auto_start": c.auto_start,
                    "enabled": c.enabled,
                    "require_for_ticket_done": c.require_for_ticket_done,
                    "description": c.description,
                    "status": snap.status.as_str(),
                    "running": snap.status.is_running(),
                    "pid": snap.pid,
                    "exit_code": snap.exit_code,
                    "elapsed_ms": snap.elapsed_ms,
                })
            })
            .collect();
        Ok(json!({ "commands": items }))
    }

    pub(super) fn handle_cmd_status(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let alias = args
            .get("alias")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?;
        let explicit_tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let cmd = {
            let conn = mcp_studio_core::lock(&self.db);
            cmd_repo::get_by_alias(conn.conn(), workspace_id, alias)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "not_found",
                        format!("command alias '{alias}' is not registered in this workspace"),
                    )
                })?
        };
        if let Some(ref tid) = explicit_tid {
            self.bind_command_tickets(workspace_id, &cmd.alias, vec![tid.clone()]);
        }
        let snap = self.commands.status(workspace_id, &cmd.alias);
        if snap.finished_at_ms.is_some() {
            if let Some(ref tid) = explicit_tid {
                self.record_snapshot_for_tickets(&snap, std::slice::from_ref(tid));
            } else {
                self.on_command_snapshot_updated(&snap);
            }
        }
        Ok(json!({
            "alias": cmd.alias,
            "mode": cmd.mode,
            "cwd_rel": cmd.cwd_rel,
            "auto_start": cmd.auto_start,
            "enabled": cmd.enabled,
            "require_for_ticket_done": cmd.require_for_ticket_done,
            "description": cmd.description,
            "status": snap.status.as_str(),
            "running": snap.status.is_running(),
            "pid": snap.pid,
            "exit_code": snap.exit_code,
            "started_at": snap.started_at_ms,
            "finished_at": snap.finished_at_ms,
            "elapsed_ms": snap.elapsed_ms,
            "trigger": snap.trigger,
            "output_tail": snap.output_tail,
            "output_truncated": snap.output_truncated,
            "error": snap.error,
        }))
    }

    pub(super) async fn handle_cmd_exec(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let alias = args
            .get("alias")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?
            .to_string();
        let explicit_tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let restart = args
            .get("restart")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let wait_ms = args.get("wait_ms").and_then(|v| v.as_u64());

        let (ws_dir, cmd, target_tickets) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = ws_repo::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            let cmd = cmd_repo::get_by_alias(conn.conn(), workspace_id, &alias)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "not_found",
                        format!(
                            "command alias '{alias}' is not registered in this workspace (add it from the Dashboard)"
                        ),
                    )
                })?;

            let tickets: Vec<String> = if let Some(ref tid) = explicit_tid {
                let exists = ticket_repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                if exists.is_none() {
                    return Err(ToolFailure::new(
                        "not_found",
                        format!("ticket '{tid}' not found in this workspace"),
                    ));
                }
                vec![tid.clone()]
            } else {
                ticket_repo::list_tickets(conn.conn(), workspace_id, Some("in_progress"))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|t| ticket_owned_by(t, agent_id, session_id))
                    .map(|t| t.id)
                    .collect()
            };

            (ws.project_dir, cmd, tickets)
        };

        if !cmd.enabled {
            return Err(ToolFailure::new(
                "policy_denied",
                format!("command alias '{alias}' is disabled in the Dashboard"),
            ));
        }

        let cwd = crate::commands_api::resolve_command_cwd(
            &ws_dir,
            &cmd.cwd_rel,
            &self.trusted_dir_projects,
        )
        .map_err(|msg| ToolFailure::new("invalid_config", msg))?;

        self.bind_command_tickets(workspace_id, &cmd.alias, target_tickets.clone());

        let mut snap = self
            .commands
            .start(StartWorkspaceCommandReq {
                workspace_id: workspace_id.to_string(),
                alias: cmd.alias.clone(),
                command: cmd.command.clone(),
                cwd,
                is_service: cmd.mode == "service",
                timeout_ms: cmd.timeout_ms,
                trigger: format!("mcp:{agent_id}"),
                restart_if_running: restart,
            })
            .await
            .map_err(map_cmd_exec_err)?;

        if let Some(ms) = wait_ms {
            snap = self.commands.wait(workspace_id, &cmd.alias, ms).await;
        }

        if snap.finished_at_ms.is_some() && !target_tickets.is_empty() {
            self.record_snapshot_for_tickets(&snap, &target_tickets);
        }

        Ok(json!({
            "alias": cmd.alias,
            "mode": cmd.mode,
            "require_for_ticket_done": cmd.require_for_ticket_done,
            "verified_tickets": if snap.finished_at_ms.is_some() { target_tickets } else { Vec::new() },
            "restarted": restart,
            "status": snap.status.as_str(),
            "running": snap.status.is_running(),
            "pid": snap.pid,
            "exit_code": snap.exit_code,
            "elapsed_ms": snap.elapsed_ms,
            "output_tail": snap.output_tail,
            "output_truncated": snap.output_truncated,
            "error": snap.error,
        }))
    }

    pub(super) async fn handle_cmd_kill(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let alias = args
            .get("alias")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?;

        let cmd = {
            let conn = mcp_studio_core::lock(&self.db);
            cmd_repo::get_by_alias(conn.conn(), workspace_id, alias)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "not_found",
                        format!("command alias '{alias}' is not registered in this workspace"),
                    )
                })?
        };

        let snap = self.commands.kill(workspace_id, &cmd.alias).await;
        Ok(json!({
            "alias": cmd.alias,
            "status": snap.status.as_str(),
            "running": snap.status.is_running(),
            "pid": snap.pid,
            "exit_code": snap.exit_code,
            "elapsed_ms": snap.elapsed_ms,
            "output_tail": snap.output_tail,
            "output_truncated": snap.output_truncated,
            "error": snap.error,
        }))
    }
}
