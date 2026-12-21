//! Git and GitHub CLI (`gh`) MCP tool dispatchers (F13).

use std::path::PathBuf;

use serde_json::Value;

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::tickets::TicketError;

use super::{ToolRuntime, fail, workspace_project_dir};

impl ToolRuntime {
    pub(super) fn handle_git_tool(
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
            let ws = self.load_workspace_required(conn.conn(), workspace_id, "for git tool")?;
            let dir = if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            } else {
                PathBuf::from(&ws.project_dir)
            };
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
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

    pub(super) fn handle_gh_tool(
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
            workspace_project_dir(conn.conn(), workspace_id).inspect_err(|_| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            })?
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
}
