//! Ticket preflight check diagnostics, Go test job wrapper, and claim-pause RAII guard.

use std::path::PathBuf;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::tickets as repo;

use super::{
    ToolRuntime, fail, job_snapshot_json, map_job_err, notice_json, now_ms, ticket_owned_by,
};

impl ToolRuntime {
    // Internal helper shared by `handle_ticket_check_async` and `handle_ticket_check_sync`;
    // a one-off struct would only wrap four immediately destructured values.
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

    pub(super) async fn handle_ticket_check_async(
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
    pub(super) fn handle_ticket_check_sync(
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

    pub(super) async fn handle_job_wait(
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
