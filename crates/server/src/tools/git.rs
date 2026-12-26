//! Git and GitHub CLI (`gh`) MCP tool dispatchers (F13).

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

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

    /// Execute mandatory path-scoped `git commit` (`D56`) after `buffer.commit` / `virtual.merge`
    /// publishes atomically, strictly outside `self.db` and `self.virtual_editor` locks,
    /// and record `commit_parity.git_committed` or `commit_parity.git_commit_failed` in `audit_log` (`T-44.7`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_auto_git_commit(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        proj_dir: &Path,
        ignored_paths: &[String],
        committed_paths: &[String],
        comment: &str,
        now: i64,
    ) -> crate::git_ops::AutoGitCommitOutcome {
        let ctx = crate::git_ops::GitCtx {
            project_dir: proj_dir,
            trusted_dir_projects: &self.trusted_dir_projects,
            ignored_paths,
            max_answer_chars: self.max_tool_answer_chars(),
        };
        let outcome = crate::git_ops::auto_git_commit_paths(&ctx, committed_paths, comment);
        let (action, meta) = if outcome.committed {
            (
                "commit_parity.git_committed",
                json!({
                    "comment": comment,
                    "git_commit_sha": outcome.commit_sha,
                    "paths": committed_paths,
                }),
            )
        } else {
            (
                "commit_parity.git_commit_failed",
                json!({
                    "comment": comment,
                    "git_commit_error": outcome.error,
                    "paths": committed_paths,
                }),
            )
        };
        let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
        let conn = mcp_studio_core::lock(&self.db);
        if repo::audit(
            conn.conn(),
            "system",
            Some(agent_id),
            action,
            Some(workspace_id),
            Some("ticket"),
            Some(ticket_id),
            &meta_str,
            now,
        )
        .is_err()
        {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }
}
