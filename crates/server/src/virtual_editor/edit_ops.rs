//! Buffer mutation operations: patch, replace, snippet patch, AST symbol op, transform.

use mcp_studio_ast_engine::{
    AstLanguage, AstTransformMatch, ast_transform_in, enclosing_symbol_in,
};
use mcp_studio_core::editor::diff::{
    SnippetPatchOutcome, apply_snippet_patch, build_unified_diff, sha256_bytes,
};
use mcp_studio_core::editor::stitcher::{BlockEdit, compose_live_edit};
use mcp_studio_core::editor::symbol::{
    plan_delete_in, plan_insert_in, plan_rename_in, plan_replace_in,
};

use super::VirtualEditorManager;
use super::helpers::*;
use super::types::*;

impl VirtualEditorManager {
    #[allow(clippy::too_many_arguments)]
    pub fn patch_buffer(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        unit: &str,
        start: usize,
        end: usize,
        replacement: &str,
        expected_hash: Option<&str>,
        allow_prepend: bool,
        now_ms: i64,
    ) -> Result<PatchBufferOutput, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for deletion (op: 'delete') and cannot be patched"
            ));
        }
        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        if let Some(exp) = expected_hash
            && !exp.trim().is_empty()
        {
            let actual = sha256_bytes(&before_bytes);
            if exp.trim() != actual {
                return Err(serde_json::json!({
                    "error": "hash_mismatch",
                    "expected_hash": exp.trim(),
                    "actual_hash": actual,
                })
                .to_string());
            }
        }
        if start == 0 && end == 0 && !sess.is_new_file && !before_bytes.is_empty() && !allow_prepend
        {
            return Err(format!(
                "refusing to prepend at start=0, end=0 on non-empty update buffer '{rel_path}' ({} bytes); use mode='replace' (or omit start/end) to replace the entire file, or pass allow_prepend=true to explicitly insert at byte 0",
                before_bytes.len()
            ));
        }
        let before_str = String::from_utf8_lossy(&before_bytes).into_owned();
        if !sess.has_whole_file_write()
            && !is_patch_allowed_for_symbol_scoped_targets(
                rel_path,
                &before_str,
                start,
                end,
                &sess.targets,
            )
        {
            return Err(format!(
                "file '{rel_path}' is scoped to AST symbol(s) {:?}; buffer.patch is only permitted for top imports/preamble, within those symbol ranges, or non-AST files (otherwise use symbol.replace / symbol.insert / symbol.rename / symbol.delete)",
                sess.targets
                    .iter()
                    .filter_map(|t| t.symbol.as_deref())
                    .collect::<Vec<_>>()
            ));
        }

        let block_hint = if !unit.is_empty() {
            unit
        } else if sess.is_new_file {
            "__file__"
        } else {
            ""
        };
        let next_edits = compose_live_edit(
            &sess.base_trunk,
            &sess.edits,
            start,
            end,
            replacement,
            ticket_id,
            block_hint,
        )
        .map_err(|e| format!("buffer patch failed: {e}"))?;

        ws.store
            .patch(&store_id, rel_path, start, end, replacement)
            .map_err(|e| format!("buffer patch failed: {e}"))?;

        let after_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let after_str = String::from_utf8_lossy(&after_bytes).into_owned();
        let diff = build_unified_diff(rel_path, &before_str, &after_str, 3);

        let patch_bytes = replacement.len();
        let target_bytes = sess.base_trunk.len();
        sess.edits = next_edits;
        Ok(PatchBufferOutput {
            edit_count: sess.edits.len(),
            patch_bytes,
            target_bytes,
            diff,
        })
    }

    /// Explicitly replace the entire contents of an open whole-file virtual buffer (or CoW branch)
    /// without risk of offset drift or accidental prepend (`I2-A.2`).
    #[allow(clippy::too_many_arguments)]
    pub fn replace_buffer(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        replacement: &str,
        expected_hash: Option<&str>,
        now_ms: i64,
    ) -> Result<PatchBufferOutput, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for deletion (op: 'delete') and cannot be patched"
            ));
        }
        if !sess.has_whole_file_write() {
            return Err(format!(
                "whole-file replace requires a whole-file create/update target in the ticket manifest; file '{rel_path}' is scoped to AST symbol(s) {:?}",
                sess.targets
                    .iter()
                    .filter_map(|t| t.symbol.as_deref())
                    .collect::<Vec<_>>()
            ));
        }
        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        if let Some(exp) = expected_hash
            && !exp.trim().is_empty()
        {
            let actual = sha256_bytes(&before_bytes);
            if exp.trim() != actual {
                return Err(serde_json::json!({
                    "error": "hash_mismatch",
                    "expected_hash": exp.trim(),
                    "actual_hash": actual,
                })
                .to_string());
            }
        }
        let before_len = before_bytes.len();
        let before_str = String::from_utf8_lossy(&before_bytes).into_owned();

        let next_edits = compose_live_edit(
            &sess.base_trunk,
            &sess.edits,
            0,
            before_len,
            replacement,
            ticket_id,
            "__file__",
        )
        .map_err(|e| format!("buffer replace failed: {e}"))?;

        ws.store
            .patch(&store_id, rel_path, 0, before_len, replacement)
            .map_err(|e| format!("buffer replace failed: {e}"))?;

        let after_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let after_str = String::from_utf8_lossy(&after_bytes).into_owned();
        let diff = build_unified_diff(rel_path, &before_str, &after_str, 3);

        let patch_bytes = replacement.len();
        let target_bytes = sess.base_trunk.len();
        sess.edits = next_edits;
        Ok(PatchBufferOutput {
            edit_count: sess.edits.len(),
            patch_bytes,
            target_bytes,
            diff,
        })
    }

    /// Self-healing snippet-anchored patch (`target` -> `replacement`) with optional
    /// `expected_hash` verification and nearest-block line hint when the anchor misses.
    #[allow(clippy::too_many_arguments)]
    pub fn patch_buffer_snippet(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        unit: &str,
        target: &str,
        replacement: &str,
        expected_hash: Option<&str>,
        now_ms: i64,
    ) -> Result<PatchBufferOutput, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for deletion (op: 'delete') and cannot be patched"
            ));
        }
        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let before_str = String::from_utf8(before_bytes)
            .map_err(|_| "buffer content is not valid UTF-8 for snippet patch".to_string())?;

        match apply_snippet_patch(rel_path, &before_str, target, replacement, expected_hash) {
            SnippetPatchOutcome::Applied {
                start_byte,
                end_byte,
                diff,
                ..
            } => {
                if !sess.has_whole_file_write()
                    && !is_patch_allowed_for_symbol_scoped_targets(
                        rel_path,
                        &before_str,
                        start_byte,
                        end_byte,
                        &sess.targets,
                    )
                {
                    return Err(format!(
                        "file '{rel_path}' is scoped to AST symbol(s) {:?}; buffer.patch is only permitted for top imports/preamble, within those symbol ranges, or non-AST files (otherwise use symbol.replace / symbol.insert / symbol.rename / symbol.delete)",
                        sess.targets
                            .iter()
                            .filter_map(|t| t.symbol.as_deref())
                            .collect::<Vec<_>>()
                    ));
                }
                let block_hint = if !unit.is_empty() {
                    unit
                } else if sess.is_new_file {
                    "__file__"
                } else {
                    ""
                };
                let next_edits = compose_live_edit(
                    &sess.base_trunk,
                    &sess.edits,
                    start_byte,
                    end_byte,
                    replacement,
                    ticket_id,
                    block_hint,
                )
                .map_err(|e| format!("buffer patch failed: {e}"))?;

                ws.store
                    .patch(&store_id, rel_path, start_byte, end_byte, replacement)
                    .map_err(|e| format!("buffer patch failed: {e}"))?;
                let patch_bytes = replacement.len();
                let target_bytes = sess.base_trunk.len();
                sess.edits = next_edits;
                Ok(PatchBufferOutput {
                    edit_count: sess.edits.len(),
                    patch_bytes,
                    target_bytes,
                    diff,
                })
            }
            SnippetPatchOutcome::HashMismatch { expected, actual } => Err(serde_json::json!({
                "error": "hash_mismatch",
                "expected_hash": expected,
                "actual_hash": actual,
            })
            .to_string()),
            SnippetPatchOutcome::AnchorNotFound { hint } => Err(serde_json::json!({
                "error": "anchor_not_found",
                "message": "target snippet was not found in current buffer; inspect nearest_match to self-heal",
                "nearest_match": hint,
            })
            .to_string()),
            SnippetPatchOutcome::AmbiguousAnchor { occurrences } => Err(serde_json::json!({
                "error": "ambiguous_anchor",
                "message": "target snippet matched multiple locations; include surrounding lines",
                "occurrences": occurrences,
            })
            .to_string()),
        }
    }

    /// Apply an AST symbol edit (`replace`, `insert`, `rename`, `delete`) to an open ticket file buffer.
    /// Enforces `FileTarget` operation & symbol bounds (`D31`).
    pub fn apply_symbol_op(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        op: SymbolOp,
        now_ms: i64,
    ) -> Result<PatchBufferOutput, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for whole-file deletion and cannot accept symbol edits"
            ));
        }

        // Enforce manifest FileTarget bounds per operation kind:
        match &op {
            SymbolOp::Replace { symbol, .. }
            | SymbolOp::Insert { symbol, .. }
            | SymbolOp::Rename {
                old_name: symbol, ..
            } => {
                let whole_file = sess.has_whole_file_write();
                let allowed_syms = sess.allowed_update_symbols();
                if !whole_file && !allowed_syms.contains(&symbol.as_str()) {
                    return Err(format!(
                        "symbol '{symbol}' on '{rel_path}' is outside ticket manifest update targets ({allowed_syms:?})"
                    ));
                }
            }
            SymbolOp::Delete { symbol, .. } => {
                let whole_file = sess.has_whole_file_write();
                let allowed_del = sess.allowed_delete_symbols();
                let allowed_upd = sess.allowed_update_symbols();
                if !whole_file
                    && !allowed_del.contains(&symbol.as_str())
                    && !allowed_upd.contains(&symbol.as_str())
                {
                    return Err(format!(
                        "symbol '{symbol}' on '{rel_path}' is outside ticket manifest delete targets ({allowed_del:?})"
                    ));
                }
            }
        }

        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let before_str = String::from_utf8(before_bytes)
            .map_err(|_| "file is not valid UTF-8 for AST symbol editing".to_string())?;
        let lang = AstLanguage::from_path(rel_path).unwrap_or(AstLanguage::Rust);

        let planned: Vec<BlockEdit> = match op {
            SymbolOp::Replace {
                symbol,
                new_content,
            } => vec![
                plan_replace_in(&before_str, &symbol, &new_content, ticket_id, lang)
                    .map_err(|e| e.to_string())?,
            ],
            SymbolOp::Insert {
                symbol,
                position,
                text,
            } => vec![
                plan_insert_in(&before_str, &symbol, position, &text, ticket_id, lang)
                    .map_err(|e| e.to_string())?,
            ],
            SymbolOp::Rename { old_name, new_name } => {
                plan_rename_in(&before_str, &old_name, &new_name, ticket_id, lang)
                    .map_err(|e| e.to_string())?
            }
            SymbolOp::Delete { symbol, force } => {
                vec![
                    plan_delete_in(&before_str, &symbol, force, ticket_id, lang)
                        .map_err(|e| e.to_string())?,
                ]
            }
        };

        let mut sorted = planned;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.start));
        let mut next_edits = sess.edits.clone();
        for e in &sorted {
            next_edits = compose_live_edit(
                &sess.base_trunk,
                &next_edits,
                e.start,
                e.end,
                &e.replacement,
                ticket_id,
                &e.block,
            )
            .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let mut patch_bytes = 0usize;
        for e in &sorted {
            patch_bytes = patch_bytes.saturating_add(e.replacement.len());
            ws.store
                .patch(&store_id, rel_path, e.start, e.end, &e.replacement)
                .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let after_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let after_str = String::from_utf8_lossy(&after_bytes).into_owned();
        let diff = build_unified_diff(rel_path, &before_str, &after_str, 3);
        let target_bytes = sess.base_trunk.len();
        sess.edits = next_edits;
        Ok(PatchBufferOutput {
            edit_count: sess.edits.len(),
            patch_bytes,
            target_bytes,
            diff,
        })
    }

    /// Snapshot the current UTF-8 buffer and SHA-256 digest for `symbol.rename` after validating
    /// frozen state, staged deletion, and ticket manifest bounds (lets callers invoke LSP rename
    /// outside the `virtual_editor` mutex).
    #[allow(clippy::too_many_arguments)]
    pub fn read_symbol_rename_buffer(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        old_name: &str,
        now_ms: i64,
    ) -> Result<(String, String), String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for whole-file deletion and cannot accept symbol edits"
            ));
        }
        let whole_file = sess.has_whole_file_write();
        let allowed_syms = sess.allowed_update_symbols();
        if !whole_file && !allowed_syms.contains(&old_name) {
            return Err(format!(
                "symbol '{old_name}' on '{rel_path}' is outside ticket manifest update targets ({allowed_syms:?})"
            ));
        }
        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let before_hash = mcp_studio_core::editor::diff::sha256_bytes(&before_bytes);
        let before_str = String::from_utf8(before_bytes)
            .map_err(|_| "file is not valid UTF-8 for AST symbol editing".to_string())?;
        Ok((before_str, before_hash))
    }

    /// Apply externally computed `symbol.rename` edits (e.g. from LSP `textDocument/rename`),
    /// verifying `expected_hash` so concurrent buffer mutations fail closed without corrupting
    /// byte offsets.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_symbol_rename_edits(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        old_name: &str,
        expected_hash: &str,
        planned: Vec<BlockEdit>,
        now_ms: i64,
    ) -> Result<PatchBufferOutput, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for whole-file deletion and cannot accept symbol edits"
            ));
        }
        let whole_file = sess.has_whole_file_write();
        let allowed_syms = sess.allowed_update_symbols();
        if !whole_file && !allowed_syms.contains(&old_name) {
            return Err(format!(
                "symbol '{old_name}' on '{rel_path}' is outside ticket manifest update targets ({allowed_syms:?})"
            ));
        }
        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let before_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let current_hash = mcp_studio_core::editor::diff::sha256_bytes(&before_bytes);
        if current_hash != expected_hash {
            return Err("buffer changed concurrently while awaiting LSP rename edits".to_string());
        }
        let before_str = String::from_utf8(before_bytes)
            .map_err(|_| "file is not valid UTF-8 for AST symbol editing".to_string())?;
        let mut sorted = planned;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.start));
        let mut next_edits = sess.edits.clone();
        for e in &sorted {
            next_edits = compose_live_edit(
                &sess.base_trunk,
                &next_edits,
                e.start,
                e.end,
                &e.replacement,
                ticket_id,
                &e.block,
            )
            .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let mut patch_bytes = 0usize;
        for e in &sorted {
            patch_bytes = patch_bytes.saturating_add(e.replacement.len());
            ws.store
                .patch(&store_id, rel_path, e.start, e.end, &e.replacement)
                .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let after_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let after_str = String::from_utf8_lossy(&after_bytes).into_owned();
        let diff = build_unified_diff(rel_path, &before_str, &after_str, 3);
        let target_bytes = sess.base_trunk.len();
        sess.edits = next_edits;
        Ok(PatchBufferOutput {
            edit_count: sess.edits.len(),
            patch_bytes,
            target_bytes,
            diff,
        })
    }

    /// Apply a declarative tree-sitter AST query transform (`symbol.transform`, `AUD-16`)
    /// directly onto an open virtual buffer or CoW branch, enforcing `D31` manifest bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_ast_transform<F>(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
        query_src: &str,
        replacement_template: &str,
        target_capture: Option<&str>,
        predicate: F,
        max_matches: usize,
        now_ms: i64,
    ) -> Result<(Vec<AstTransformMatch>, usize, usize, usize), String>
    where
        F: FnMut(&std::collections::BTreeMap<String, String>) -> bool,
    {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => (
                branch_store_id(ticket_id, rel_path, b),
                ws.branches
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .ok_or_else(|| {
                        format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
            None => (
                session_store_id(ticket_id, rel_path),
                ws.sessions
                    .get_mut(&(ticket_id.to_string(), rel_path.to_string()))
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?,
            ),
        };
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{rel_path}' is marked for whole-file deletion and cannot accept AST transforms"
            ));
        }

        ws.store.tick(now_ms);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        let current_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let current_str = String::from_utf8(current_bytes)
            .map_err(|_| "file is not valid UTF-8 for AST transform".to_string())?;
        let lang = AstLanguage::from_path(rel_path)
            .ok_or_else(|| format!("unsupported AST language for '{rel_path}'"))?;

        let matches = ast_transform_in(
            &current_str,
            query_src,
            replacement_template,
            target_capture,
            predicate,
            max_matches,
            lang,
        )
        .map_err(|e| e.to_string())?;

        if matches.is_empty() {
            return Ok((Vec::new(), sess.edits.len(), 0, sess.base_trunk.len()));
        }

        let whole_file = sess.has_whole_file_write();
        let allowed_syms: Vec<String> = sess
            .allowed_update_symbols()
            .into_iter()
            .map(str::to_string)
            .collect();

        let mut planned: Vec<BlockEdit> = Vec::with_capacity(matches.len());
        for m in &matches {
            let enclosing = enclosing_symbol_in(&current_str, m.start_byte, lang)
                .map_err(|e| format!("failed to resolve enclosing symbol on '{rel_path}': {e}"))?
                .map(|s| s.name);
            if !whole_file {
                let Some(ref sym_name) = enclosing else {
                    return Err(format!(
                        "AST transform match at byte [{}..{}] on '{rel_path}' is outside ticket manifest update symbols ({allowed_syms:?})",
                        m.start_byte, m.end_byte
                    ));
                };
                if !allowed_syms.iter().any(|a| a == sym_name) {
                    return Err(format!(
                        "AST transform match inside symbol '{sym_name}' on '{rel_path}' is outside ticket manifest update symbols ({allowed_syms:?})"
                    ));
                }
            }
            let block = match enclosing {
                Some(sym) => format!("sym::{sym}"),
                None => format!("transform:{}:{}", m.start_byte, m.end_byte),
            };
            planned.push(BlockEdit {
                ticket_id: ticket_id.to_string(),
                block,
                start: m.start_byte,
                end: m.end_byte,
                replacement: m.replacement.clone(),
            });
        }

        ws.store.tick(now_ms);
        let mut sorted = planned;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.start));
        let mut next_edits = sess.edits.clone();
        for e in &sorted {
            next_edits = compose_live_edit(
                &sess.base_trunk,
                &next_edits,
                e.start,
                e.end,
                &e.replacement,
                ticket_id,
                &e.block,
            )
            .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let mut patch_bytes = 0usize;
        for e in &sorted {
            patch_bytes = patch_bytes.saturating_add(e.replacement.len());
            ws.store
                .patch(&store_id, rel_path, e.start, e.end, &e.replacement)
                .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let target_bytes = sess.base_trunk.len();
        sess.edits = next_edits;
        Ok((matches, sess.edits.len(), patch_bytes, target_bytes))
    }
}
