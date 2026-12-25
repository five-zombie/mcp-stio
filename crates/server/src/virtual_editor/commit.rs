//! Atomic ticket commit pipeline and streaming asset copy into workspace.

use std::path::Path;
use std::time::Duration;

use mcp_studio_ast_engine::{AstLanguage, AstTree};
use mcp_studio_core::editor::buffer::safe_relative;
use mcp_studio_core::editor::commit::{CommitOutcome, CommitRequest};
use mcp_studio_core::editor::diff::{
    build_unified_diff, format_bytes_in_memory_for_path, sha256_bytes,
};
use mcp_studio_core::editor::preflight::syntax_preflight_tree_in;
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::tickets::{FileOp, FileTarget};

use super::VirtualEditorManager;
use super::helpers::*;
use super::srp_cache::{SrpEvaluationReport, StagedSrpBuffer, evaluate_buffers_srp};
use super::types::*;

impl VirtualEditorManager {
    /// Commit all active file buffers (and any manifest whole-file `delete` targets) for `ticket_id`
    /// via two-phase validation + `CommitPipeline` (`QuiesceGate` + unified `stitch_buffer` +
    /// preflight + optional LSP overlay + formatter + atomic publish, `I2-A.1` / `I2-A.3` / `I2-B.2`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_ticket(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        manifest: &[FileTarget],
        options: CommitOptions<'_>,
        now_ms: i64,
    ) -> Result<Vec<CommittedFileEntry>, String> {
        self.commit_ticket_detailed(
            workspace_id,
            project_dir,
            ticket_id,
            manifest,
            options,
            now_ms,
        )
        .map(|(entries, _)| entries)
    }

    /// Variant of [`Self::commit_ticket`] that also reports which formatter backend ran
    /// (`Some("lsp")`, `Some("cli")`, or `None` when `auto_format` is false).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_ticket_detailed(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        manifest: &[FileTarget],
        options: CommitOptions<'_>,
        now_ms: i64,
    ) -> Result<(Vec<CommittedFileEntry>, Option<&'static str>), String> {
        self.commit_ticket_detailed_with_srp(
            workspace_id,
            project_dir,
            ticket_id,
            manifest,
            options,
            now_ms,
        )
        .map(|(entries, backend, _)| (entries, backend))
    }

    /// Variant of [`Self::commit_ticket_detailed`] that additionally evaluates the Phase-1
    /// SRP gate (`FR-18`, reusing parsed preflight AST trees) and returns the SRP evaluation
    /// report alongside committed entries (`T-43.5`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_ticket_detailed_with_srp(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        manifest: &[FileTarget],
        options: CommitOptions<'_>,
        now_ms: i64,
    ) -> Result<
        (
            Vec<CommittedFileEntry>,
            Option<&'static str>,
            SrpEvaluationReport,
        ),
        String,
    > {
        self.commit_ticket_detailed_with_gates(
            workspace_id,
            project_dir,
            ticket_id,
            manifest,
            options,
            now_ms,
        )
        .map(|out| (out.entries, out.format_backend, out.srp_report))
    }

    /// Full Phase-1 gated commit variant evaluating syntax preflight, LSP overlay diagnostics,
    /// parallel public contract & dangling-module guards, strict behavior-preserving refactor
    /// checks, SRP gate (`F43`), and Commit Parity Gate (`F44` / `T-44.3`) before atomic publish.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_ticket_detailed_with_gates(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        manifest: &[FileTarget],
        options: CommitOptions<'_>,
        now_ms: i64,
    ) -> Result<CommitTicketOutput, String> {
        let ws = self.ensure_workspace(workspace_id, project_dir)?;

        let mut ticket_paths: Vec<String> = ws
            .sessions
            .keys()
            .filter(|(tid, _)| tid == ticket_id)
            .map(|(_, p)| p.clone())
            .collect();
        ticket_paths.sort();

        // Include whole-file `delete` entries from the ticket manifest even if `buffer.open`
        // was not explicitly called for them.
        let mut whole_file_deletes: Vec<String> = manifest
            .iter()
            .filter(|t| t.op == FileOp::Delete && t.symbol.is_none())
            .map(|t| t.path.clone())
            .collect();
        whole_file_deletes.sort();
        whole_file_deletes.dedup();

        if ticket_paths.is_empty() && whole_file_deletes.is_empty() {
            return Err(format!("no open buffer for ticket '{ticket_id}'"));
        }

        // Check if any open session is frozen before mutating disk.
        for p in &ticket_paths {
            if let Some(sess) = ws.sessions.get(&(ticket_id.to_string(), p.clone()))
                && sess.frozen
            {
                return Err("buffer is frozen because ticket is pending".to_string());
            }
        }

        // All paths touched by this ticket (excluded from dangling-module check on delete).
        let mut all_touched_paths: Vec<String> = manifest.iter().map(|t| t.path.clone()).collect();
        for p in &ticket_paths {
            if !all_touched_paths.contains(p) {
                all_touched_paths.push(p.clone());
            }
        }

        // Verify no dangling Rust module/import references remain before deleting any `.rs` file.
        for del_path in &whole_file_deletes {
            if is_knowledges_path(del_path) {
                let kdir = crate::knowledges::KNOWLEDGES_DIR;
                return Err(format!("virtual:write cannot delete files in {kdir}/"));
            }
            let dangling =
                find_dangling_rust_module_refs(project_dir, del_path, &all_touched_paths);
            if !dangling.is_empty() {
                return Err(format!(
                    "cannot delete '{del_path}': active Rust module/import references remain at {}",
                    dangling.join(", ")
                ));
            }
        }

        // Fail fast if any target file is already held by another commit before touching disk.
        for p in ticket_paths.iter().chain(whole_file_deletes.iter()) {
            if ws.pipeline.gate().is_held(p) {
                return Err(format!("file '{p}' is currently held by another commit"));
            }
        }

        // Phase 1: Pure stitch + syntax preflight + optional LSP overlay diagnostics across ALL
        // non-delete files BEFORE writing any file to disk or recording any `committed_log` unit.
        // Uses the exact same `stitch_session_bytes` (`stitch_buffer`) as `buffer.preview`.
        let mut prevalidated: Vec<(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)> =
            Vec::with_capacity(ticket_paths.len());
        let mut prevalidated_trees: Vec<Option<AstTree>> = Vec::with_capacity(ticket_paths.len());
        for path in &ticket_paths {
            let Some(sess) = ws
                .sessions
                .get(&(ticket_id.to_string(), path.clone()))
                .cloned()
            else {
                continue;
            };
            if sess.staged_delete {
                continue;
            }
            let committed_since_base: Vec<BlockEdit> = ws
                .committed_log
                .get(path)
                .map(|log| log.get(sess.base_commit_idx..).unwrap_or(&[]).to_vec())
                .unwrap_or_default();
            let stitched = match stitch_session_bytes(ws, path, &sess) {
                Ok(bytes) => bytes,
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(format!("commit failed on '{path}': {e}"));
                }
            };
            let detected_lang = AstLanguage::from_path(path);
            let preflight_res = (|| -> Result<Option<AstTree>, String> {
                let text = std::str::from_utf8(&stitched)
                    .map_err(|_| "file is not valid UTF-8".to_string())?;
                let parsed_tree = if !options.skip_syntax_preflight
                    && let Some(lang) = detected_lang
                {
                    syntax_preflight_tree_in(&stitched, lang)?
                } else {
                    None
                };
                if let Some(resolver) = options.diagnostic_resolver {
                    let file_resolver = resolver.clone().with_file_path(path);
                    let diags = file_resolver
                        .check_overlay_diagnostics(
                            text,
                            Duration::from_millis(
                                mcp_studio_ast_engine::DEFAULT_LSP_OVERLAY_WAIT_MS,
                            ),
                        )
                        .map_err(|e| e.to_string())?;
                    let errors: Vec<String> = diags
                        .into_iter()
                        .filter(|d| d.severity == "error")
                        .map(|d| format!("{}:{}: {}", d.line, d.column, d.message))
                        .collect();
                    if !errors.is_empty() {
                        return Err(format!(
                            "LSP diagnostic gate failed:\n{}",
                            errors.join("\n")
                        ));
                    }
                }
                Ok(parsed_tree)
            })();
            let parsed_tree = match preflight_res {
                Ok(tree) => tree,
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(format!("commit failed on '{path}': preflight failed: {e}"));
                }
            };
            prevalidated.push((path.clone(), sess, committed_since_base, stitched));
            prevalidated_trees.push(parsed_tree);
        }

        // Fail fast on partial split commits (declared manifest `op: "create"` split targets not
        // yet staged alongside source `op: "update"`) before dangling-module checks emit noisier
        // errors for the unstaged module file (`F44` / `T-44.3`).
        if let Some(parity_in) = options.parity_gate
            && super::parity_guard::is_partial_split_staged(manifest, &prevalidated)
        {
            match super::parity_guard::prepare_phase1_parity(
                project_dir,
                &prevalidated,
                &prevalidated_trees,
                &whole_file_deletes,
            )
            .and_then(|prepared| {
                super::parity_guard::evaluate_phase1_commit_parity(manifest, &prepared, parity_in)
            }) {
                Ok(_) => {}
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(e);
                }
            }
        }

        // AUD-D40-09 / FR-18.10 #9: public symbols referenced by active parallel tickets'
        // contracts/refs must stay compatible (origin file or valid re-export), and the staged
        // commit must leave no dangling Rust module/import references.
        if let Err(e) = super::contract_guard::verify_required_public_symbols(
            project_dir,
            &prevalidated,
            &whole_file_deletes,
            options.required_public_symbols,
        ) {
            purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
            return Err(format!("public_contract_violation: {e}"));
        }
        if let Err(e) = super::contract_guard::verify_dangling_module_refs(
            project_dir,
            &prevalidated,
            &whole_file_deletes,
        ) {
            purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
            return Err(format!("dangling_module_reference: {e}"));
        }

        // Prepare Phase-1 AST/JSON parity surfaces once (reusing preflight AST trees) so
        // `refactor_guard` and `CommitParityGate` never duplicate tree-sitter parsing (`T-44.3`).
        let prepared_parity =
            if options.strict_behavior_preserving_refactor || options.parity_gate.is_some() {
                match super::parity_guard::prepare_phase1_parity(
                    project_dir,
                    &prevalidated,
                    &prevalidated_trees,
                    &whole_file_deletes,
                ) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                        return Err(format!("commit failed: {e}"));
                    }
                }
            } else {
                None
            };

        // AUD-D40-03 (Option A strict): auto-escalated `refactor` splits without Lead approval
        // must commit atomically with all manifest update+create files, move at least one symbol
        // from a source `update` file into a new `create` file (removing the source definition),
        // and preserve every public `(name, contract_hash)` identically (no new `pub*` items).
        if options.strict_behavior_preserving_refactor {
            let empty_surfaces = std::collections::BTreeMap::new();
            let cached_surfaces = prepared_parity
                .as_ref()
                .map(|p| &p.cached_surfaces)
                .unwrap_or(&empty_surfaces);
            if let Err(e) = super::refactor_guard::verify_behavior_preserving_refactor(
                manifest,
                &whole_file_deletes,
                &prevalidated,
                cached_surfaces,
            ) {
                purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                return Err(format!("refactor_not_behavior_preserving: {e}"));
            }
        }

        // Phase 1 SRP Gate (FR-18 / T-43.5): reuse preflight AST trees before any disk write.
        let srp_report = if let Some(srp_in) = options.srp_gate {
            let owned_texts: Vec<(String, bool, String, String)> = prevalidated
                .iter()
                .map(|(path, sess, _, stitched)| {
                    (
                        path.clone(),
                        sess.is_new_file,
                        String::from_utf8_lossy(&sess.base_trunk).into_owned(),
                        String::from_utf8_lossy(stitched).into_owned(),
                    )
                })
                .collect();
            let staged: Vec<StagedSrpBuffer<'_>> = owned_texts
                .iter()
                .zip(prevalidated_trees.iter())
                .map(|((path, is_new, before, after), tree)| StagedSrpBuffer {
                    path: path.as_str(),
                    is_new_file: *is_new,
                    before_text: before.as_str(),
                    after_text: after.as_str(),
                    after_tree: tree.as_ref(),
                })
                .collect();
            let report = evaluate_buffers_srp(&staged, srp_in.peers, srp_in.waivers, srp_in.cfg);
            if !report.blocking.is_empty() {
                purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                let payload = serde_json::json!({
                    "blocking": report.blocking,
                    "warnings": report.warnings,
                });
                return Err(format!("srp_gate_rejected: {payload}"));
            }
            report
        } else {
            SrpEvaluationReport::default()
        };
        drop(prevalidated_trees);

        // Phase 1 Commit Parity Gate (F44 / T-44.3): runs after SRP gate, before formatter/publish.
        let parity_summary = if let Some(parity_in) = options.parity_gate {
            let Some(ref prepared) = prepared_parity else {
                purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                return Err("commit parity surfaces unavailable".to_string());
            };
            match super::parity_guard::evaluate_phase1_commit_parity(manifest, prepared, parity_in)
            {
                Ok(summary) => summary,
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(e);
                }
            }
        } else {
            CommitParityAuditSummary::default()
        };

        let mut committed_entries = Vec::new();
        let mut format_backend: Option<&'static str> = None;

        // Phase 2: Execute non-delete open sessions (create / update) through CommitPipeline.
        for (path, sess, committed_since_base, expected_stitched) in prevalidated {
            let base_trunk = sess.base_trunk.clone();
            let edits = sess.edits.clone();
            let store_id = session_store_id(ticket_id, &path);
            let req = CommitRequest {
                ticket_id: &store_id,
                path: &path,
                base_trunk: &base_trunk,
                edits: edits.clone(),
                committed_since_base,
            };

            let before_disk_bytes = match std::fs::read(project_dir.join(&path)) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => base_trunk.to_vec(),
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(format!(
                        "commit failed on '{path}': failed to read current disk file: {e}"
                    ));
                }
            };
            let before_hash = sha256_bytes(&before_disk_bytes);
            let before_content = String::from_utf8_lossy(&before_disk_bytes).into_owned();

            ws.pipeline.set_auto_format(options.auto_format);
            let mut file_format_backend: Option<&'static str> = None;
            let commit_res = ws.pipeline.commit_with_formatter(
                &mut ws.store,
                &req,
                |bytes| {
                    if bytes != expected_stitched.as_slice() {
                        return Err("internal stitch parity mismatch between preview and commit"
                            .to_string());
                    }
                    Ok(())
                },
                |bytes, lang, rel_path| {
                    if options.format_lsp_allowed
                        && let Some(ast_lang) = lang
                        && let Ok(text) = std::str::from_utf8(bytes)
                        && let Some(bin) =
                            mcp_studio_ast_engine::detect_lsp_in_path_for_project(ast_lang, project_dir)
                    {
                        let lsp = mcp_studio_ast_engine::LspSidecarSource::new(project_dir)
                            .with_language(ast_lang)
                            .with_file_path(rel_path)
                            .with_binary(bin);
                        if options.format_lsp_strict || lsp.is_session_warm() {
                            let opts =
                                mcp_studio_ast_engine::LspFormattingOptions::for_language(ast_lang);
                            match lsp.format_document(text, &opts) {
                                Ok(Some(formatted)) => {
                                    file_format_backend = Some("lsp");
                                    return formatted.into_bytes();
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    eprintln!(
                                        "mcp-studio: LSP formatting failed for '{rel_path}', falling back to CLI formatter: {e}"
                                    );
                                }
                            }
                        }
                    }
                    file_format_backend = Some("cli");
                    format_bytes_in_memory_for_path(bytes, lang, Some(rel_path))
                },
                now_ms,
            );
            ws.pipeline.set_auto_format(false);
            if let Some(fb) = file_format_backend {
                format_backend = Some(match format_backend {
                    Some("lsp") if fb == "lsp" => "lsp",
                    Some(_) => "cli",
                    None => fb,
                });
            }
            let outcome = match commit_res {
                Ok(out) => out,
                Err(e) => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(format!("commit failed on '{path}': {e}"));
                }
            };

            match outcome {
                CommitOutcome::Published {
                    path: pub_path,
                    bytes,
                    ..
                } => {
                    let after_bytes =
                        read_bytes_or_empty_if_not_found(&project_dir.join(&pub_path), &pub_path)?;
                    let after_hash = sha256_bytes(&after_bytes);
                    let after_content = String::from_utf8_lossy(&after_bytes).into_owned();
                    let diff = build_unified_diff(&pub_path, &before_content, &after_content, 3);
                    ws.committed_log
                        .entry(pub_path.clone())
                        .or_default()
                        .extend(edits);
                    ws.sessions
                        .remove(&(ticket_id.to_string(), pub_path.clone()));
                    committed_entries.push(CommittedFileEntry::Published {
                        path: pub_path,
                        bytes,
                        before_hash,
                        after_hash,
                        before_content,
                        unified_diff: diff.unified_diff,
                    });
                }
                CommitOutcome::Deleted { .. } => {}
                CommitOutcome::Deferred => {
                    purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                    return Err(format!("file '{path}' is currently held by another commit"));
                }
            }
        }

        // 2. Execute atomic file deletions (`op: "delete"`, `symbol: None`) through `QuiesceGate`.
        for del_path in &whole_file_deletes {
            let before_disk_bytes =
                read_bytes_or_empty_if_not_found(&project_dir.join(del_path), del_path)?;
            let before_hash = sha256_bytes(&before_disk_bytes);
            let before_content = String::from_utf8_lossy(&before_disk_bytes).into_owned();
            let diff = build_unified_diff(del_path, &before_content, "", 3);

            let store_id = session_store_id(ticket_id, del_path);
            let outcome = ws
                .pipeline
                .delete_file(&mut ws.store, &store_id, del_path, now_ms)
                .map_err(|e| format!("atomic delete failed on '{del_path}': {e}"))?;
            match outcome {
                CommitOutcome::Deleted { path: rm_path, .. } => {
                    ws.sessions
                        .remove(&(ticket_id.to_string(), rm_path.clone()));
                    ws.committed_log.remove(&rm_path);
                    committed_entries.push(CommittedFileEntry::Deleted {
                        path: rm_path,
                        before_hash,
                        before_content,
                        unified_diff: diff.unified_diff,
                    });
                }
                CommitOutcome::Deferred => {
                    return Err(format!(
                        "file '{del_path}' is currently held by another commit"
                    ));
                }
                CommitOutcome::Published { .. } => {}
            }
        }

        // Clean up any CoW branches remaining for this ticket.
        let branch_keys: Vec<(String, String)> = ws
            .branches
            .keys()
            .filter(|(tid, _, _)| tid == ticket_id)
            .map(|(_, p, b)| (p.clone(), b.clone()))
            .collect();
        for (p, b) in branch_keys {
            ws.branches
                .remove(&(ticket_id.to_string(), p.clone(), b.clone()));
            // Best-effort branch journal cleanup after primary ticket commit.
            if let Err(e) = ws.store.discard(&branch_store_id(ticket_id, &p, &b)) {
                eprintln!(
                    "mcp-studio: failed to discard branch journal for {ticket_id}/{p}@{b}: {e}"
                );
            }
        }
        prune_orphan_committed_logs(ws);

        Ok(CommitTicketOutput {
            entries: committed_entries,
            format_backend,
            srp_report,
            parity_summary,
        })
    }

    /// Stream-copy a reference asset from `<knowledge_dir>/raw-assets/` into the workspace source
    /// tree under `CommitPipeline::copy_file_streaming` (`F42` / `T-42.4`).
    ///
    /// Enforces `is_knowledges_path_in`, forbidden root segments, `ignored_paths`, identical
    /// source/destination extension (`extension_mismatch`), `QuiesceGate`, and cross-ticket buffer
    /// isolation without loading binary files into RAM or `BufferStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn copy_asset_to_workspace(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        knowledge_dir: &str,
        ignored_paths: &[String],
        ticket_id: &str,
        source_abs: &Path,
        source_filename: &str,
        dest_rel: &str,
        conflict_policy: mcp_studio_core::editor::commit::CopyConflictPolicy,
        now_ms: i64,
    ) -> Result<AssetCopyOutcome, String> {
        let rel = safe_relative(dest_rel)
            .ok_or_else(|| format!("invalid destination path: '{dest_rel}'"))?;
        let norm_dest = rel.to_string_lossy().replace('\\', "/");

        if is_knowledges_path_in(&norm_dest, knowledge_dir) {
            let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
            return Err(format!(
                "cannot copy asset into {kdir}/ via asset.copy (knowledge & raw-assets are read-only from MCP)"
            ));
        }

        const FORBIDDEN_DEST_SEGMENTS: &[&str] = &[
            ".git",
            ".github",
            ".vscode",
            ".idea",
            ".venv",
            "venv",
            "node_modules",
            "target",
            "__pycache__",
            ".knl-data",
            ".next",
            ".zig-cache",
            ".dev-data",
        ];
        if rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::Normal(seg)
                    if seg
                        .to_str()
                        .is_some_and(|s| FORBIDDEN_DEST_SEGMENTS.contains(&s))
            )
        }) {
            return Err(format!(
                "destination path '{norm_dest}' targets a forbidden directory"
            ));
        }

        for pat in ignored_paths {
            let trimmed = pat.trim().trim_start_matches("./").trim_end_matches('/');
            if !trimmed.is_empty()
                && (norm_dest == trimmed || norm_dest.starts_with(&format!("{trimmed}/")))
            {
                return Err(format!(
                    "destination path '{norm_dest}' is excluded by workspace ignored_paths"
                ));
            }
        }

        let src_ext = source_filename
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .ok_or_else(|| "source asset must have an extension".to_string())?;
        let dst_ext = norm_dest
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .ok_or_else(|| {
                "extension_mismatch: destination path must have the same extension as source"
                    .to_string()
            })?;
        if src_ext != dst_ext {
            return Err(format!(
                "extension_mismatch: source extension '.{src_ext}' does not match destination '.{dst_ext}'"
            ));
        }

        let canon_project = std::fs::canonicalize(project_dir)
            .map_err(|e| format!("project_dir is not accessible: {e}"))?;
        let dest_abs = canon_project.join(&rel);
        if let Some(parent) = dest_abs.parent()
            && parent.exists()
        {
            let canon_parent = std::fs::canonicalize(parent)
                .map_err(|e| format!("destination parent is not accessible: {e}"))?;
            if !canon_parent.starts_with(&canon_project) {
                return Err("destination path escapes project_dir boundary".to_string());
            }
        }

        let ws = self.ensure_workspace(workspace_id, &canon_project)?;
        if ws.pipeline.gate().is_held(&norm_dest) {
            return Err(format!(
                "destination '{norm_dest}' is currently held by another commit"
            ));
        }
        if ws
            .sessions
            .keys()
            .any(|(tid, p)| tid != ticket_id && p == &norm_dest)
        {
            return Err(format!(
                "destination '{norm_dest}' is currently opened in a virtual buffer by another ticket"
            ));
        }

        let outcome = ws.pipeline.copy_file_streaming(
            source_abs,
            &norm_dest,
            ticket_id,
            conflict_policy,
            now_ms,
        );
        match outcome {
            Ok(mcp_studio_core::editor::commit::CopyOutcome::Copied {
                dest_path,
                bytes,
                sha256,
                before_hash,
                replaced,
                renamed,
                ..
            }) => Ok(AssetCopyOutcome {
                dest_path,
                bytes,
                sha256,
                before_hash,
                replaced,
                renamed,
            }),
            Ok(mcp_studio_core::editor::commit::CopyOutcome::Deferred) => Err(format!(
                "destination '{norm_dest}' is currently held by another commit"
            )),
            Err(e) => Err(e.to_string()),
        }
    }
}
