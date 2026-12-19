//! Workspace knowledge documents (`knowledge.*`, D28 / D32) and project
//! memory tools (`memory.*`, FR-10 / T-20.2).

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{ToolRuntime, workspace_knowledge_dir, workspace_project_dir};

impl ToolRuntime {
    pub(super) fn handle_knowledge_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir_opt, knowledge_dir) = {
            let conn = mcp_studio_core::lock(&self.db);
            (
                workspace_project_dir(conn.conn(), workspace_id),
                workspace_knowledge_dir(conn.conn(), workspace_id),
            )
        };
        let proj_dir = proj_dir_opt.ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("workspace project_dir is not configured for {knowledge_dir}/ access"),
            )
        })?;

        match tool {
            "knowledge.list" => {
                let files = crate::knowledges::list_knowledge_files_in(&proj_dir, &knowledge_dir)
                    .map_err(|e| ToolFailure::new("knowledge_error", e))?;
                Ok(json!({
                    "knowledge_dir": knowledge_dir,
                    "files": files,
                    "knl_view_detected": crate::knowledges::is_knl_view_installed(),
                }))
            }
            "knowledge.read" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let (norm, content) =
                    crate::knowledges::read_knowledge_file_in(&proj_dir, &knowledge_dir, path)
                        .map_err(|e| ToolFailure::new("knowledge_error", e))?;
                if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
                    let digest = mcp_studio_storage::capability::sha256_hex(content.as_bytes());
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::capability::record_knowledge_read(
                        conn.conn(),
                        workspace_id,
                        sid,
                        &norm,
                        &digest,
                        now,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                }
                Ok(json!({ "knowledge_dir": knowledge_dir, "path": norm, "content": content }))
            }
            "knowledge.write" => {
                let delegated = match session_id {
                    Some(sid) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                            conn.conn(),
                            workspace_id,
                            sid,
                            now,
                        )
                        .unwrap_or(false)
                    }
                    None => false,
                };
                if !delegated {
                    return Err(ToolFailure::new(
                        "knowledge_write_not_delegated",
                        "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                    ));
                }
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                let append = args
                    .get("append")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                crate::knowledges::write_knowledge_file_in(
                    &proj_dir,
                    &knowledge_dir,
                    path,
                    content,
                    append,
                )
                .map_err(|e| ToolFailure::new("knowledge_error", e))
            }
            "knowledge.scaffold" => {
                let delegated = match session_id {
                    Some(sid) => {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                            conn.conn(),
                            workspace_id,
                            sid,
                            now,
                        )
                        .unwrap_or(false)
                    }
                    None => false,
                };
                if !delegated {
                    return Err(ToolFailure::new(
                        "knowledge_write_not_delegated",
                        "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                    ));
                }
                let preset = args
                    .get("preset")
                    .and_then(|v| v.as_str())
                    .unwrap_or("minimal");
                let feature_slug = args.get("feature_slug").and_then(|v| v.as_str());
                let project_name = args.get("project_name").and_then(|v| v.as_str());
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                crate::knowledges::scaffold_knowledge_in(
                    &proj_dir,
                    &knowledge_dir,
                    preset,
                    feature_slug,
                    project_name,
                    overwrite,
                )
                .map_err(|e| ToolFailure::new("knowledge_error", e))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown knowledge tool")),
        }
    }

    /// Handle `memory.list` / `memory.read` / `memory.write` / `memory.rename` / `memory.delete` / `memory.onboarding` (FR-10, T-20.2).
    pub(super) fn handle_memory_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        use mcp_studio_storage::memories::{self, MemoryError, ProjectMemory};

        let map_mem_err = |e: MemoryError| match e {
            MemoryError::InvalidName => ToolFailure::new("invalid_memory_name", e.to_string()),
            MemoryError::InvalidScope => ToolFailure::new("invalid_memory_scope", e.to_string()),
            MemoryError::ReadOnly => ToolFailure::new("memory_read_only", e.to_string()),
            MemoryError::Duplicate => ToolFailure::new("memory_exists", e.to_string()),
            MemoryError::NotFound => ToolFailure::new("memory_not_found", e.to_string()),
            MemoryError::Db(m) => ToolFailure::new("db_error", m),
        };
        let mem_json = |m: &ProjectMemory| {
            json!({
                "id": m.id,
                "scope": m.scope,
                "name": m.name,
                "ref": m.mem_ref(),
                "content": m.content,
                "read_only": m.read_only,
                "ignored": m.ignored,
                "created_at": m.created_at,
                "updated_at": m.updated_at,
            })
        };
        let require_delegation = || -> Result<(), ToolFailure> {
            let delegated = match session_id {
                Some(sid) => {
                    let conn = mcp_studio_core::lock(&self.db);
                    mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                        conn.conn(),
                        workspace_id,
                        sid,
                        now,
                    )
                    .unwrap_or(false)
                }
                None => false,
            };
            if !delegated {
                return Err(ToolFailure::new(
                    "knowledge_write_not_delegated",
                    "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
                ));
            }
            Ok(())
        };

        match tool {
            "memory.list" => {
                let scope = args.get("scope").and_then(|v| v.as_str());
                let topic = args.get("topic").and_then(|v| v.as_str());
                let include_ignored = args
                    .get("include_ignored")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let conn = mcp_studio_core::lock(&self.db);
                let items =
                    memories::list(conn.conn(), workspace_id, scope, topic, include_ignored)
                        .map_err(map_mem_err)?;
                let onboarding =
                    memories::get_onboarding(conn.conn(), workspace_id).map_err(map_mem_err)?;
                let list: Vec<Value> = items
                    .iter()
                    .map(|m| {
                        json!({
                            "id": m.id,
                            "scope": m.scope,
                            "name": m.name,
                            "ref": m.mem_ref(),
                            "read_only": m.read_only,
                            "ignored": m.ignored,
                            "updated_at": m.updated_at,
                        })
                    })
                    .collect();
                Ok(json!({
                    "memories": list,
                    "count": list.len(),
                    "onboarding_completed": onboarding.is_some(),
                }))
            }
            "memory.read" => {
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let found = memories::read(conn.conn(), workspace_id, &scope, &name)
                    .map_err(map_mem_err)?
                    .ok_or_else(|| ToolFailure::new("memory_not_found", "memory not found"))?;
                Ok(json!({ "memory": mem_json(&found) }))
            }
            "memory.write" => {
                require_delegation()?;
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let saved = memories::write(
                    conn.conn(),
                    workspace_id,
                    &scope,
                    &name,
                    content,
                    false,
                    now,
                )
                .map_err(map_mem_err)?;
                Ok(json!({ "memory": mem_json(&saved) }))
            }
            "memory.rename" => {
                require_delegation()?;
                let raw_old = args
                    .get("old_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
                let raw_new = args
                    .get("new_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
                let old_scope_opt = args.get("old_scope").and_then(|v| v.as_str());
                let new_scope_opt = args
                    .get("new_scope")
                    .and_then(|v| v.as_str())
                    .or(old_scope_opt);
                let (old_scope, old_name) =
                    memories::normalize_scope_and_name(old_scope_opt, raw_old)
                        .map_err(map_mem_err)?;
                let (new_scope, new_name) =
                    memories::normalize_scope_and_name(new_scope_opt, raw_new)
                        .map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let rep = memories::rename(
                    conn.conn(),
                    workspace_id,
                    &old_scope,
                    &old_name,
                    &new_scope,
                    &new_name,
                    now,
                )
                .map_err(map_mem_err)?;
                Ok(json!({
                    "memory": mem_json(&rep.memory),
                    "updated_references": rep.updated_references,
                    "skipped_read_only": rep.skipped_read_only,
                }))
            }
            "memory.delete" => {
                require_delegation()?;
                let raw_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let scope_opt = args.get("scope").and_then(|v| v.as_str());
                let (scope, name) =
                    memories::normalize_scope_and_name(scope_opt, raw_name).map_err(map_mem_err)?;
                let conn = mcp_studio_core::lock(&self.db);
                let deleted = memories::delete(conn.conn(), workspace_id, &scope, &name, false)
                    .map_err(map_mem_err)?;
                if !deleted {
                    return Err(ToolFailure::new("memory_not_found", "memory not found"));
                }
                Ok(json!({ "deleted": true, "scope": scope, "name": name }))
            }
            "memory.onboarding" => {
                require_delegation()?;
                let summary_arg = args.get("summary").and_then(|v| v.as_str());
                let conn = mcp_studio_core::lock(&self.db);
                if let Some(existing) =
                    memories::get_onboarding(conn.conn(), workspace_id).map_err(map_mem_err)?
                {
                    let parsed: Value =
                        serde_json::from_str(&existing.summary_json).unwrap_or_else(|_| json!({}));
                    return Ok(json!({
                        "already_completed": true,
                        "completed_at": existing.completed_at,
                        "summary": parsed,
                    }));
                }

                let detected = workspace_project_dir(conn.conn(), workspace_id)
                    .and_then(|dir| mcp_studio_core::policy::detect_project_stack(&dir).ok());
                let summary_val = json!({
                    "notes": summary_arg.unwrap_or(""),
                    "detected_stack": detected,
                });
                let summary_json =
                    serde_json::to_string(&summary_val).unwrap_or_else(|_| "{}".into());
                let (record, newly_completed) = memories::mark_onboarding_completed(
                    conn.conn(),
                    workspace_id,
                    &summary_json,
                    now,
                )
                .map_err(map_mem_err)?;

                // Write initial `onboarding` project memory if it does not already exist.
                if newly_completed
                    && memories::read(
                        conn.conn(),
                        workspace_id,
                        memories::SCOPE_PROJECT,
                        "onboarding",
                    )
                    .map_err(map_mem_err)?
                    .is_none()
                {
                    let body = if let Some(s) = summary_arg.filter(|s| !s.trim().is_empty()) {
                        s.to_string()
                    } else {
                        format!(
                            "# Project Onboarding

Recorded automatically.

```json
{}
```
",
                            serde_json::to_string_pretty(&summary_val)
                                .unwrap_or_else(|_| "{}".into())
                        )
                    };
                    memories::write(
                        conn.conn(),
                        workspace_id,
                        memories::SCOPE_PROJECT,
                        "onboarding",
                        &body,
                        false,
                        now,
                    )
                    .map_err(|e| {
                        ToolFailure::new(
                            "db_error",
                            format!("failed to persist onboarding memory: {e}"),
                        )
                    })?;
                }

                Ok(json!({
                    "already_completed": !newly_completed,
                    "completed_at": record.completed_at,
                    "summary": summary_val,
                }))
            }
            _ => Err(ToolFailure::new("tool_not_found", "unknown memory tool")),
        }
    }
}
