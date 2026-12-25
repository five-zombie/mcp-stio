//! AST symbol mutations, workspace rename preview, and `symbol.transform` (`AUD-16`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::tickets as repo;

use super::super::batch::{
    CompiledBatchPred, compile_capture_where_predicates, eval_capture_where,
};
use super::super::{ToolRuntime, fail};

struct SymbolTransformPreviewSpec<'a> {
    query_src: &'a str,
    replacement: &'a str,
    target_capture: Option<&'a str>,
    compiled_where: &'a [(String, CompiledBatchPred)],
    max_matches: usize,
}

impl ToolRuntime {
    fn preview_workspace_symbol_rename(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let old_name = args
            .get("old_name")
            .or_else(|| args.get("symbol"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
        let new_name = args
            .get("new_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
        if old_name == new_name {
            return Err(ToolFailure::new(
                "invalid_params",
                "new_name must differ from old_name",
            ));
        }
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, ignored, symbol_source_mode) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            (PathBuf::from(&ws.project_dir), ignored, ws.symbol_source)
        };
        if let Some(p) = rel_path_opt {
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
        }
        let mode =
            mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode).unwrap_or_default();
        let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
        if matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp) && !lsp_allowed {
            return Err(ToolFailure::new(
                "lsp_not_delegated",
                "session is not delegated for lsp_exec (D44)",
            ));
        }

        self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;

        let (defs, refs, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let defs = mcp_studio_storage::symbol_index::find_definitions(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let refs = mcp_studio_storage::symbol_index::find_references(
                conn.conn(),
                workspace_id,
                old_name,
                None,
            )
            .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }
            (defs, refs, mpaths)
        };

        // Optional LSP rename preview path (never executes `workspace/applyEdit`).
        let lsp_anchor = rel_path_opt.or_else(|| defs.first().map(|d| d.path.as_str()));
        if lsp_allowed
            && let Some(anchor_rel) = lsp_anchor
            && let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(anchor_rel)
            && let Some(lsp_bin) =
                mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
        {
            let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                .with_language(lang)
                .with_file_path(anchor_rel)
                .with_binary(lsp_bin);
            let is_strict = matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp);
            if (is_strict || lsp.is_session_warm())
                && let Ok(anchor_abs) = mcp_studio_core::policy::resolve_safe_path(
                    &proj_dir,
                    anchor_rel,
                    &ignored,
                    false,
                    &[],
                )
                && let Ok(anchor_src) = std::fs::read_to_string(&anchor_abs)
            {
                let prepare_res = lsp.prepare_rename_symbol(&anchor_src, old_name);
                let rename_res = match prepare_res {
                    Ok(_) => lsp.rename_symbol(&anchor_src, old_name, new_name),
                    Err(e) => Err(e),
                };
                match rename_res {
                    Ok(Some(ws_edit)) => {
                        let affected_files: Vec<String> = {
                            let set: std::collections::BTreeSet<String> =
                                ws_edit.documents.iter().map(|d| d.path.clone()).collect();
                            set.into_iter().collect()
                        };
                        let mut in_manifest_files = Vec::new();
                        let mut out_of_manifest_files = Vec::new();
                        for p in &affected_files {
                            if manifest_paths.contains(p) {
                                in_manifest_files.push(p.clone());
                            } else {
                                out_of_manifest_files.push(p.clone());
                            }
                        }
                        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
                            .iter()
                            .map(|p| json!({ "op": "update", "path": p }))
                            .collect();
                        let edits_json: Vec<Value> = ws_edit
                            .documents
                            .iter()
                            .map(|doc| {
                                let doc_edits: Vec<Value> = doc
                                    .edits
                                    .iter()
                                    .map(|e| {
                                        json!({
                                            "start_byte": e.span.byte_range.map(|(s, _)| s),
                                            "end_byte": e.span.byte_range.map(|(_, end)| end),
                                            "start_line": e.span.start.row + 1,
                                            "start_column": e.span.start.column + 1,
                                            "end_line": e.span.end.row + 1,
                                            "end_column": e.span.end.column + 1,
                                            "new_text": e.new_text,
                                        })
                                    })
                                    .collect();
                                json!({
                                    "path": doc.path,
                                    "version": doc.version,
                                    "in_manifest": manifest_paths.contains(&doc.path),
                                    "edits": doc_edits,
                                })
                            })
                            .collect();
                        let total_edits = ws_edit.total_edits();
                        let safe_single_file =
                            out_of_manifest_files.is_empty() && affected_files.len() <= 1;
                        return Ok(json!({
                            "preview": true,
                            "backend": "lsp",
                            "old_name": old_name,
                            "new_name": new_name,
                            "ticket_id": ticket_id_opt,
                            "edits": edits_json,
                            "total_edits": total_edits,
                            "total_occurrences": total_edits,
                            "affected_files": affected_files,
                            "in_manifest_files": in_manifest_files,
                            "out_of_manifest_files": out_of_manifest_files,
                            "suggested_manifest_targets": suggested_manifest_targets,
                            "safe_single_file": safe_single_file,
                        }));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        if is_strict {
                            return Err(ToolFailure::new("ast_error", e.to_string()));
                        }
                        eprintln!(
                            "mcp-studio: LSP rename preview failed for '{old_name}', falling back to symbol_index: {e}"
                        );
                    }
                }
            }
        }

        let mut affected_set: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for d in &defs {
            affected_set.insert(d.path.clone());
        }
        for r in &refs {
            affected_set.insert(r.path.clone());
        }

        let affected_files: Vec<String> = affected_set.into_iter().collect();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        for p in &affected_files {
            if manifest_paths.contains(p) {
                in_manifest_files.push(p.clone());
            } else {
                out_of_manifest_files.push(p.clone());
            }
        }
        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        let defs_json: Vec<Value> = defs
            .iter()
            .map(|d| {
                json!({
                    "path": d.path,
                    "language": d.language,
                    "name": d.name,
                    "kind": d.kind,
                    "public": d.is_public,
                    "start_line": d.start_line,
                    "end_line": d.end_line,
                    "in_manifest": manifest_paths.contains(&d.path),
                })
            })
            .collect();
        let refs_json: Vec<Value> = refs
            .iter()
            .map(|r| {
                json!({
                    "path": r.path,
                    "name": r.symbol_name,
                    "line": r.line,
                    "column": r.column,
                    "start_byte": r.start_byte,
                    "end_byte": r.end_byte,
                    "in_manifest": manifest_paths.contains(&r.path),
                })
            })
            .collect();

        let total_occurrences = defs_json.len() + refs_json.len();
        let safe_single_file = out_of_manifest_files.is_empty() && affected_files.len() <= 1;

        Ok(json!({
            "preview": true,
            "backend": "symbol_index",
            "old_name": old_name,
            "new_name": new_name,
            "ticket_id": ticket_id_opt,
            "definitions": defs_json,
            "references": refs_json,
            "total_occurrences": total_occurrences,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "safe_single_file": safe_single_file,
        }))
    }

    pub(in crate::tools) fn handle_symbol_op(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        if tool == "symbol.rename"
            && args
                .get("preview")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            return self.preview_workspace_symbol_rename(workspace_id, session_id, args, now);
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;

        let (lock_sym, op) = match tool {
            "symbol.replace" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let content = args
                    .get("content")
                    .or_else(|| args.get("new_content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "content is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Replace {
                        symbol: sym.to_string(),
                        new_content: content.to_string(),
                    },
                )
            }
            "symbol.insert" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let pos_str = args
                    .get("position")
                    .and_then(|v| v.as_str())
                    .unwrap_or("after");
                let position = match pos_str {
                    "before" => mcp_studio_core::editor::symbol::InsertPosition::Before,
                    "after" => mcp_studio_core::editor::symbol::InsertPosition::After,
                    _ => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            "position must be 'before' or 'after'",
                        ));
                    }
                };
                let text = args
                    .get("text")
                    .or_else(|| args.get("content"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "text is required"))?;
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Insert {
                        symbol: sym.to_string(),
                        position,
                        text: text.to_string(),
                    },
                )
            }
            "symbol.rename" => {
                let old_name = args
                    .get("old_name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "old_name is required"))?;
                let new_name = args
                    .get("new_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "new_name is required"))?;
                (
                    old_name.to_string(),
                    crate::virtual_editor::SymbolOp::Rename {
                        old_name: old_name.to_string(),
                        new_name: new_name.to_string(),
                    },
                )
            }
            "symbol.delete" => {
                let sym = args
                    .get("symbol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol is required"))?;
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                (
                    sym.to_string(),
                    crate::virtual_editor::SymbolOp::Delete {
                        symbol: sym.to_string(),
                        force,
                    },
                )
            }
            _ => {
                return Err(ToolFailure::new("tool_not_found", "unknown symbol tool"));
            }
        };

        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            &lock_sym,
            now,
        )?;

        let mut symbol_backend = "tree_sitter";
        let mut lsp_other_files: Vec<String> = Vec::new();
        let lsp_rename_out = if let crate::virtual_editor::SymbolOp::Rename {
            ref old_name,
            ref new_name,
        } = op
        {
            let ws_meta = {
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                    .filter(|ws| !ws.project_dir.trim().is_empty())
                    .map(|ws| (PathBuf::from(&ws.project_dir), ws.symbol_source))
            };
            if let Some((proj_dir, mode_str)) = ws_meta {
                let mode =
                    mcp_studio_ast_engine::SymbolSourceMode::parse(&mode_str).unwrap_or_default();
                let lsp_allowed =
                    self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
                let is_strict = matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp);
                if is_strict && !lsp_allowed {
                    return Err(ToolFailure::new(
                        "lsp_not_delegated",
                        "session is not delegated for lsp_exec (D44)",
                    ));
                }
                if lsp_allowed
                    && let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(rel_path)
                    && let Some(lsp_bin) =
                        mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
                {
                    let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                        .with_language(lang)
                        .with_file_path(rel_path)
                        .with_binary(lsp_bin);
                    if is_strict || lsp.is_session_warm() {
                        let (before_str, before_hash) = {
                            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                            ve.read_symbol_rename_buffer(
                                workspace_id,
                                tid,
                                branch,
                                rel_path,
                                old_name,
                                now,
                            )
                            .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
                        };
                        let prepare_res = lsp.prepare_rename_symbol(&before_str, old_name);
                        let rename_res = match prepare_res {
                            Ok(_) => lsp.rename_symbol(&before_str, old_name, new_name),
                            Err(e) => Err(e),
                        };
                        match rename_res {
                            Ok(Some(ws_edit)) => {
                                let norm_target = rel_path.trim().trim_start_matches("./");
                                let mut planned = Vec::new();
                                let mut incomplete_span = false;
                                for doc in &ws_edit.documents {
                                    if doc.path.trim_start_matches("./") == norm_target {
                                        for e in &doc.edits {
                                            if let Some((start, end)) = e.span.byte_range
                                                && start <= end
                                                && end <= before_str.len()
                                            {
                                                planned.push(
                                                    mcp_studio_core::editor::stitcher::BlockEdit {
                                                        start,
                                                        end,
                                                        replacement: e.new_text.clone(),
                                                        ticket_id: tid.to_string(),
                                                        block: old_name.to_string(),
                                                    },
                                                );
                                            } else {
                                                incomplete_span = true;
                                            }
                                        }
                                    } else {
                                        lsp_other_files.push(doc.path.clone());
                                    }
                                }
                                if incomplete_span {
                                    if is_strict {
                                        return Err(ToolFailure::new(
                                            "ast_error",
                                            "LSP rename edit returned invalid or missing byte range",
                                        ));
                                    }
                                    None
                                } else if !planned.is_empty() {
                                    symbol_backend = "lsp";
                                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                                    Some(
                                        ve.apply_symbol_rename_edits(
                                            workspace_id,
                                            tid,
                                            branch,
                                            rel_path,
                                            old_name,
                                            &before_hash,
                                            planned,
                                            now,
                                        )
                                        .map_err(|e| ToolFailure::new("symbol_edit_error", e))?,
                                    )
                                } else {
                                    None
                                }
                            }
                            Ok(None) => None,
                            Err(e) => {
                                if is_strict {
                                    return Err(ToolFailure::new("ast_error", e.to_string()));
                                }
                                eprintln!(
                                    "mcp-studio: LSP symbol.rename failed for '{old_name}', falling back to tree-sitter: {e}"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let out = match lsp_rename_out {
            Some(out) => out,
            None => {
                let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                ve.apply_symbol_op(workspace_id, tid, branch, rel_path, op, now)
                    .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
            }
        };
        {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::commands::invalidate_ticket_verifications(
                conn.conn(),
                workspace_id,
                tid,
            )
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new("db_error", e.to_string())
            })?;
        }
        self.record_ws_metric(workspace_id, |m| {
            m.patch_ops = m.patch_ops.saturating_add(1);
            m.total_patch_bytes = m.total_patch_bytes.saturating_add(out.patch_bytes as u64);
            m.total_target_file_bytes = m
                .total_target_file_bytes
                .saturating_add(out.target_bytes as u64);
        });
        let srp_hints = if matches!(tool, "symbol.insert" | "symbol.replace") {
            Some(self.compute_buffer_srp_hints(workspace_id, tid, branch, rel_path)?)
        } else {
            None
        };
        let mut resp = json!({
            "ticket_id": tid,
            "path": rel_path,
            "symbol": lock_sym,
            "backend": symbol_backend,
            "edit_count": out.edit_count,
            "patch_bytes": out.patch_bytes,
            "buffer_hash": out.diff.after_hash,
            "lines_added": out.diff.lines_added,
            "lines_removed": out.diff.lines_removed,
            "unified_diff": out.diff.unified_diff,
        });
        if let (Some(hints), Some(obj)) = (srp_hints, resp.as_object_mut()) {
            obj.insert("srp_hints".to_string(), json!(hints));
        }
        if tool == "symbol.rename" {
            let sync_target = {
                let conn = mcp_studio_core::lock(&self.db);
                if let (Ok(Some(ws)), Ok(Some(ticket))) = (
                    mcp_studio_storage::workspaces::get(conn.conn(), workspace_id),
                    repo::get_ticket(conn.conn(), workspace_id, tid),
                ) && !ws.project_dir.trim().is_empty()
                {
                    match self.parse_workspace_ignored_paths(&ws.ignored_paths_json) {
                        Ok(ignored) => Some((PathBuf::from(&ws.project_dir), ignored, ticket)),
                        Err(e) => {
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "skipping symbol index sync: corrupt workspace ignored_paths_json",
                                    "workspace_id": workspace_id,
                                    "error": e.message,
                                })
                            );
                            None
                        }
                    }
                } else {
                    None
                }
            };
            if let Some((proj_dir, ignored, ticket)) = sync_target {
                if let Err(e) =
                    self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)
                {
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "non-blocking symbol index sync failed before rename preview",
                            "workspace_id": workspace_id,
                            "error": e.message,
                        })
                    );
                }
                let conn = mcp_studio_core::lock(&self.db);
                let manifest_paths: std::collections::BTreeSet<String> =
                    repo::parse_ticket_files(&ticket.files_json)
                        .into_iter()
                        .map(|f| f.path)
                        .collect();
                let mut out_of_manifest: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                for p in &lsp_other_files {
                    if p != rel_path && !manifest_paths.contains(p) {
                        out_of_manifest.insert(p.clone());
                    }
                }
                if let Ok(refs) = mcp_studio_storage::symbol_index::find_references(
                    conn.conn(),
                    workspace_id,
                    &lock_sym,
                    None,
                ) {
                    for r in refs {
                        if r.path != rel_path && !manifest_paths.contains(&r.path) {
                            out_of_manifest.insert(r.path);
                        }
                    }
                }
                if !out_of_manifest.is_empty()
                    && let Some(obj) = resp.as_object_mut()
                {
                    let files: Vec<String> = out_of_manifest.into_iter().collect();
                    obj.insert(
                        "cross_file_warnings".to_string(),
                        json!({
                            "out_of_manifest_files": files,
                            "message": "Indexed references exist in files outside this ticket's manifest; run symbol.rename(preview=true) to inspect full cross-file impact."
                        }),
                    );
                }
            }
        }
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    /// Declarative tree-sitter AST codemod (`symbol.transform`, `AUD-16`).
    ///
    /// - `preview: true`: dry-run on `path` (or all matching workspace files) with
    ///   `check_syntax_in` preflight and ticket manifest coverage checks.
    /// - `preview: false` (default): writes matched edits into the claimed ticket's
    ///   CoW Virtual Editor buffer (or `branch`), enforcing locks & `D31` bounds.
    pub(in crate::tools) fn handle_symbol_transform(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        const DEFAULT_MAX_MATCHES: usize = 128;
        const HARD_MAX_MATCHES: usize = 256;

        let query_src = args
            .get("query")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "query is required"))?;
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "replacement is required"))?;
        let target_capture = args
            .get("target_capture")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let max_matches = args
            .get("max_matches")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, HARD_MAX_MATCHES))
            .unwrap_or(DEFAULT_MAX_MATCHES);
        let preview = args
            .get("preview")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let compiled_where = compile_capture_where_predicates(args.get("where"))?;

        if preview {
            return self.preview_symbol_transform(
                workspace_id,
                args,
                SymbolTransformPreviewSpec {
                    query_src,
                    replacement,
                    target_capture,
                    compiled_where: &compiled_where,
                    max_matches,
                },
                now,
            );
        }

        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let branch = args.get("branch").and_then(|v| v.as_str());

        self.verify_active_virtual_ticket(
            workspace_id,
            tid,
            agent_id,
            session_id,
            rel_path,
            "",
            now,
        )?;

        let (matches, edit_count, patch_bytes, target_bytes) = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.apply_ast_transform(
                workspace_id,
                tid,
                branch,
                rel_path,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(&compiled_where, caps),
                max_matches,
                now,
            )
            .map_err(|e| ToolFailure::new("symbol_edit_error", e))?
        };

        if !matches.is_empty() {
            {
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::commands::invalidate_ticket_verifications(
                    conn.conn(),
                    workspace_id,
                    tid,
                )
                .map_err(|e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", e.to_string())
                })?;
            }
            self.record_ws_metric(workspace_id, |m| {
                m.patch_ops = m.patch_ops.saturating_add(1);
                m.total_patch_bytes = m.total_patch_bytes.saturating_add(patch_bytes as u64);
                m.total_target_file_bytes = m
                    .total_target_file_bytes
                    .saturating_add(target_bytes as u64);
            });
        }

        let matches_json: Vec<Value> = matches
            .iter()
            .map(|m| {
                json!({
                    "start_line": m.start_line,
                    "end_line": m.end_line,
                    "start_byte": m.start_byte,
                    "end_byte": m.end_byte,
                    "original": m.original,
                    "replacement": m.replacement,
                    "captures": m.captures,
                })
            })
            .collect();

        let mut resp = json!({
            "preview": false,
            "ticket_id": tid,
            "path": rel_path,
            "match_count": matches_json.len(),
            "edit_count": edit_count,
            "patch_bytes": patch_bytes,
            "matches": matches_json,
        });
        if let Some(b) = branch
            && !b.trim().is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("branch".to_string(), json!(b.trim()));
        }
        Ok(resp)
    }

    fn preview_symbol_transform(
        &self,
        workspace_id: &str,
        args: &Value,
        spec: SymbolTransformPreviewSpec<'_>,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let SymbolTransformPreviewSpec {
            query_src,
            replacement,
            target_capture,
            compiled_where,
            max_matches,
        } = spec;
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let lang_filter =
            match args
                .get("language")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(mcp_studio_ast_engine::AstLanguage::parse(raw).ok_or_else(
                    || ToolFailure::new("invalid_params", format!("unsupported language '{raw}'")),
                )?),
                None => None,
            };
        let path_prefix = args
            .get("path_prefix")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ticket_id_opt = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (proj_dir, candidate_paths, manifest_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            let proj_dir = PathBuf::from(&ws.project_dir);

            let mut mpaths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(tid) = ticket_id_opt {
                let ticket = repo::get_ticket(conn.conn(), workspace_id, tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                for ft in repo::parse_ticket_files(&ticket.files_json) {
                    mpaths.insert(ft.path);
                }
            }

            let paths: Vec<String> = if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
                vec![p.to_string()]
            } else {
                drop(conn);
                self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;
                let conn = mcp_studio_core::lock(&self.db);
                let mut stmt = conn
                    .conn()
                    .prepare(
                        "SELECT path FROM workspace_symbol_index_files WHERE workspace_id = ?1 ORDER BY path ASC",
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rows = stmt
                    .query_map(params![workspace_id], |r| r.get::<_, String>(0))
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let mut collected = Vec::new();
                for r in rows {
                    let p = r.map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    if let Some(pref) = path_prefix
                        && !p.starts_with(pref)
                    {
                        continue;
                    }
                    if let Some(want_lang) = lang_filter
                        && mcp_studio_ast_engine::AstLanguage::from_path(&p) != Some(want_lang)
                    {
                        continue;
                    }
                    collected.push(p);
                }
                collected
            };
            (proj_dir, paths, mpaths)
        };

        let mut files_json = Vec::new();
        let mut affected_files = Vec::new();
        let mut in_manifest_files = Vec::new();
        let mut out_of_manifest_files = Vec::new();
        let mut total_matches = 0usize;

        for rel_path in &candidate_paths {
            let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(rel_path) else {
                if rel_path_opt.is_some() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("unsupported AST language for '{rel_path}'"),
                    ));
                }
                continue;
            };
            let abs = proj_dir.join(rel_path);
            let src = match std::fs::read_to_string(&abs) {
                Ok(s) => s,
                Err(e) => {
                    if rel_path_opt.is_some() {
                        return Err(ToolFailure::new(
                            "not_found",
                            format!("cannot read file '{rel_path}': {e}"),
                        ));
                    }
                    if e.kind() != std::io::ErrorKind::NotFound {
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "skipping unreadable file during symbol transform",
                                "workspace_id": workspace_id,
                                "path": rel_path,
                                "error": e.to_string(),
                            })
                        );
                    }
                    continue;
                }
            };
            let matches = match mcp_studio_ast_engine::ast_transform_in(
                &src,
                query_src,
                replacement,
                target_capture,
                |caps| eval_capture_where(compiled_where, caps),
                max_matches,
                lang,
            ) {
                Ok(m) => m,
                Err(e) => {
                    // Single-file or explicit language filter: propagate query error directly.
                    if rel_path_opt.is_some() || lang_filter.is_some() {
                        return Err(ToolFailure::new("ast_error", e.to_string()));
                    }
                    // Multi-language workspace scan: skip grammars where the S-expression node kind doesn't exist.
                    continue;
                }
            };
            if matches.is_empty() && rel_path_opt.is_none() {
                continue;
            }

            let mut preview_src = src.clone();
            let mut rev = matches.clone();
            rev.sort_by_key(|m| std::cmp::Reverse(m.start_byte));
            for m in &rev {
                preview_src.replace_range(m.start_byte..m.end_byte, &m.replacement);
            }
            let preflight_err = mcp_studio_ast_engine::check_syntax_in(&preview_src, lang)
                .err()
                .map(|e| e.to_string());

            let in_manifest = manifest_paths.contains(rel_path);
            if !matches.is_empty() {
                affected_files.push(rel_path.clone());
                if in_manifest {
                    in_manifest_files.push(rel_path.clone());
                } else {
                    out_of_manifest_files.push(rel_path.clone());
                }
                total_matches += matches.len();
            }

            let m_json: Vec<Value> = matches
                .iter()
                .map(|m| {
                    json!({
                        "start_line": m.start_line,
                        "end_line": m.end_line,
                        "start_byte": m.start_byte,
                        "end_byte": m.end_byte,
                        "original": m.original,
                        "replacement": m.replacement,
                        "captures": m.captures,
                    })
                })
                .collect();

            files_json.push(json!({
                "path": rel_path,
                "language": lang.as_str(),
                "match_count": m_json.len(),
                "in_manifest": in_manifest,
                "preflight_ok": preflight_err.is_none(),
                "preflight_error": preflight_err,
                "matches": m_json,
            }));
        }

        let suggested_manifest_targets: Vec<Value> = out_of_manifest_files
            .iter()
            .map(|p| json!({ "op": "update", "path": p }))
            .collect();

        Ok(json!({
            "preview": true,
            "ticket_id": ticket_id_opt,
            "files_scanned": candidate_paths.len(),
            "total_matches": total_matches,
            "affected_files": affected_files,
            "in_manifest_files": in_manifest_files,
            "out_of_manifest_files": out_of_manifest_files,
            "suggested_manifest_targets": suggested_manifest_targets,
            "files": files_json,
        }))
    }
}
