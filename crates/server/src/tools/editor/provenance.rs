//! Edit provenance listing and revert handlers (`D30`).

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::super::{ToolRuntime, workspace_knowledge_dir, workspace_project_dir};

impl ToolRuntime {
    pub(in crate::tools) fn handle_buffer_provenance(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("list");

        if action.eq_ignore_ascii_case("revert") {
            let edit_id = args
                .get("edit_id")
                .or_else(|| args.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", "edit_id is required for revert")
                })?;
            let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);

            let (proj_dir, knowledge_dir, entry) = {
                let conn = mcp_studio_core::lock(&self.db);
                let dir = workspace_project_dir(conn.conn(), workspace_id)
                    .inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "workspace project_dir is not configured",
                        )
                    })?;
                let kdir =
                    workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })?;
                let rec = mcp_studio_storage::edit_provenance::get_entry(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "provenance entry not found"))?;
                if rec.reverted_at.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_state",
                        format!("provenance entry {edit_id} was already reverted"),
                    ));
                }
                (dir, kdir, rec)
            };

            if crate::virtual_editor::is_knowledges_path_in(&entry.path, &knowledge_dir) {
                return Err(ToolFailure::new(
                    "revert_failed",
                    format!("cannot revert {knowledge_dir}/ files via virtual:write"),
                ));
            }

            let (new_hash, unified_diff, revert_op) =
                crate::virtual_editor::revert_provenance_entry(&proj_dir, &entry, force)
                    .map_err(|e| ToolFailure::new("revert_failed", e))?;

            let mut symbol_index_touched = false;
            let (revert_prov_id, deleted_after_revert) = {
                let conn = mcp_studio_core::lock(&self.db);
                let marked = mcp_studio_storage::edit_provenance::mark_reverted(
                    conn.conn(),
                    workspace_id,
                    edit_id,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to mark edit provenance reverted: {e}"),
                    )
                })?;
                let rev_id = mcp_studio_storage::edit_provenance::record_entry_with_session(
                    conn.conn(),
                    workspace_id,
                    &entry.ticket_id,
                    agent_id,
                    session_id,
                    entry.model_entry_key.as_deref(),
                    &entry.path,
                    "reverted",
                    &entry.after_hash,
                    &new_hash,
                    "",
                    &unified_diff,
                    now,
                )
                .map_err(|e| {
                    ToolFailure::new(
                        "db_error",
                        format!("failed to record revert edit provenance: {e}"),
                    )
                })?;
                if marked && entry.op != "reverted" {
                    mcp_studio_storage::reputation::record_ticket_reputation_outcome(
                        conn.conn(),
                        workspace_id,
                        &entry.ticket_id,
                        entry.mcp_session_id.as_deref(),
                        entry.model_entry_key.as_deref(),
                        mcp_studio_core::reputation::ReputationOutcome::Rejected,
                        now,
                    )
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new(
                            "db_error",
                            format!("failed to update model reputation on revert: {e}"),
                        )
                    })?;
                }
                let abs = proj_dir.join(&entry.path);
                let exists_after = abs.exists();
                if exists_after {
                    match std::fs::read_to_string(&abs) {
                        Ok(content) => {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            symbol_index_touched = true;
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                &entry.path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after edit.revert",
                                        "workspace_id": workspace_id,
                                        "path": entry.path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        Err(e) => {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to read reverted file for symbol reindex",
                                    "workspace_id": workspace_id,
                                    "path": entry.path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                } else {
                    symbol_index_touched = true;
                    if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                        conn.conn(),
                        workspace_id,
                        &entry.path,
                    ) {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "failed to remove deleted file from symbol index after edit.revert",
                                "workspace_id": workspace_id,
                                "path": entry.path,
                                "error": e.to_string(),
                            })
                        );
                    }
                }
                (Some(rev_id), !exists_after)
            };
            if symbol_index_touched {
                self.invalidate_symbol_count(workspace_id);
            }
            if deleted_after_revert {
                mcp_studio_ast_engine::close_lsp_document(&proj_dir, &entry.path);
            }

            return Ok(json!({
                "reverted": true,
                "edit_id": edit_id,
                "revert_provenance_id": revert_prov_id,
                "path": entry.path,
                "ticket_id": entry.ticket_id,
                "op": revert_op,
                "new_hash": new_hash,
                "unified_diff": unified_diff,
            }));
        }

        let path_filter = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_filter = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(25);

        let entries = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::edit_provenance::list_provenance(
                conn.conn(),
                workspace_id,
                path_filter,
                ticket_filter,
                limit,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let items: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "ticket_id": e.ticket_id,
                    "agent_id": e.agent_id,
                    "mcp_session_id": e.mcp_session_id,
                    "model_entry_key": e.model_entry_key,
                    "path": e.path,
                    "op": e.op,
                    "before_hash": e.before_hash,
                    "after_hash": e.after_hash,
                    "unified_diff": e.unified_diff,
                    "created_at": e.created_at,
                    "reverted_at": e.reverted_at,
                })
            })
            .collect();

        Ok(json!({
            "entries": items,
            "total": items.len(),
        }))
    }
}
