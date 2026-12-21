//! Background job tool handlers (`job.{start,status,log,cancel,list}`) and error mapping.

use std::path::PathBuf;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::ToolRuntime;

impl ToolRuntime {
    pub(super) fn dispatch_job_tool(
        &self,
        conn: &rusqlite::Connection,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        _session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);
        match tool {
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
                let raw_dir = self
                    .load_workspace_required(conn, workspace_id, "for job cwd")?
                    .project_dir;
                let cwd = (!raw_dir.trim().is_empty()).then(|| PathBuf::from(raw_dir));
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
            "job.log" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id is required"))?;
                let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or(mcp_studio_core::jobs::DEFAULT_JOB_LOG_LIMIT_BYTES);
                let page = self
                    .jobs
                    .read_log(workspace_id, &jid, offset, limit)
                    .map_err(map_job_err)?;
                Ok(json!({
                    "job_id": page.job_id,
                    "status": page.status.as_str(),
                    "offset": page.offset,
                    "next_offset": page.next_offset,
                    "base_offset": page.base_offset,
                    "total_bytes": page.total_bytes,
                    "has_more": page.has_more,
                    "eof": page.eof,
                    "truncated_before": page.truncated_before,
                    "chunk": page.chunk,
                }))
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
}

pub(super) fn map_job_err(e: mcp_studio_core::jobs::JobError) -> ToolFailure {
    use mcp_studio_core::jobs::JobError;
    match e {
        JobError::InvalidCommand(m) => ToolFailure::new("invalid_params", m),
        JobError::CapacityReached | JobError::WorkspaceLimitReached => {
            ToolFailure::new("queue_full", e.to_string())
        }
        JobError::NotFound => ToolFailure::new("not_found", e.to_string()),
    }
}

pub(super) fn job_snapshot_json(s: &mcp_studio_core::jobs::JobSnapshot, heartbeat: bool) -> Value {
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
