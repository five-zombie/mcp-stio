//! MCP tools for executing and monitoring Dashboard-registered workspace commands by alias.
//!
//! Security boundary:
//! - Agents CANNOT register, modify, or delete command definitions or pass arbitrary shell strings.
//! - Agents may only list (`cmd.list`), inspect (`cmd.status`), start/restart (`cmd.exec`),
//!   or terminate (`cmd.kill`) aliases configured by the operator in the Dashboard.

use serde_json::{Value, json};

use mcp_studio_core::commands::{
    CommandExecError, CommandRuntimeSnapshot, StartWorkspaceCommandReq,
};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::commands as cmd_repo;
use mcp_studio_storage::workspaces as ws_repo;

use super::ToolRuntime;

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
        let snap = self.commands.status(workspace_id, &cmd.alias);
        Ok(json!({
            "alias": cmd.alias,
            "mode": cmd.mode,
            "cwd_rel": cmd.cwd_rel,
            "auto_start": cmd.auto_start,
            "enabled": cmd.enabled,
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
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let alias = args
            .get("alias")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?;
        let restart = args
            .get("restart")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let wait_ms = args.get("wait_ms").and_then(|v| v.as_u64());

        let (ws_dir, cmd) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = ws_repo::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            let cmd = cmd_repo::get_by_alias(conn.conn(), workspace_id, alias)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "not_found",
                        format!(
                            "command alias '{alias}' is not registered in this workspace (add it from the Dashboard)"
                        ),
                    )
                })?;
            (ws.project_dir, cmd)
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

        Ok(json!({
            "alias": cmd.alias,
            "mode": cmd.mode,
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
