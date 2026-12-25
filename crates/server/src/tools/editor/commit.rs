//! Atomic virtual buffer commit and pending-safe merge handlers (`D24`, `D28`, `D31`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;

use super::super::{
    ClaimPauseGuard, ToolRuntime, fail, load_effective_workspace_gates, ticket_owned_by,
};
use super::parity_gate::{
    parse_commit_comment, parse_merge_comments, parse_parity_explanations, parse_split_mappings,
};

impl ToolRuntime {
    pub(in crate::tools) fn handle_buffer_commit(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let tid = args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("ticket_required", "ticket_id is required"))?;

        // Load workspace path & unified quality gates once outside disk commit / VE locks (`T-44.8`).
        let (proj_dir, ws_kdir, symbol_source_mode, ignored_paths) = {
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
            (
                PathBuf::from(&ws.project_dir),
                crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir).to_string(),
                ws.symbol_source,
                ignored,
            )
        };
        let ws_gates = load_effective_workspace_gates(Some(&proj_dir), &ws_kdir)?;

        // Step [0]: Validate mandatory commit comment (when gate ON) and optional parity inputs before touching disk.
        let commit_comment = if ws_gates.commit_comment_required {
            parse_commit_comment(args)?
        } else {
            args.get("comment")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("workspace commit for ticket {tid}"))
        };
        let parity_explanations = parse_parity_explanations(args)?;
        let split_mappings = parse_split_mappings(args)?;

        // Run janitor tick first so expired virtual sessions move to hold or `pending`.
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let excluded_pending = self.collect_pending_tickets_json(workspace_id);

        let (ticket, strict_behavior_preserving_refactor) = {
            let conn = mcp_studio_core::lock(&self.db);
            let t = repo::get_ticket(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
            let strict_refactor = if t.ticket_type.as_deref() == Some("refactor") {
                repo::is_auto_escalated_without_lead_approval(conn.conn(), workspace_id, tid)
                    .inspect_err(|_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    })
                    .map_err(fail)?
            } else {
                false
            };
            (t, strict_refactor)
        };
        if ticket.claim_hold_at.is_some() {
            return Err(ToolFailure::new(
                "claim_on_hold",
                format!(
                    "ticket '{tid}' is on hold after its claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) before committing"
                ),
            ));
        }
        if ticket.state == "pending" {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, tid);
            drop(ve);
            if domain::is_pending_parity_review(&ticket.state, &ticket.pending_reason) {
                return Err(ToolFailure::new(
                    "pending_human_review",
                    format!(
                        "ticket '{tid}' is frozen awaiting human commit parity review in the Dashboard"
                    ),
                )
                .with_data(json!({
                    "ticket_id": tid,
                    "state": ticket.state,
                    "pending_reason": ticket.pending_reason,
                    "human_review_required": true,
                })));
            }
            return Ok(json!({
                "committed": false,
                "ticket_id": tid,
                "excluded_pending": excluded_pending,
            }));
        }
        if !ticket_owned_by(&ticket, agent_id, session_id) {
            return Err(ToolFailure::new(
                "ticket_not_owned",
                format!("ticket '{tid}' is not owned by this session/agent"),
            ));
        }

        // Pause claim timer while preflight/diagnostics and disk commit run (I2-C.3).
        let _claim_pause = ClaimPauseGuard::for_ticket(self, workspace_id, tid, now);

        // Optimistic contract-version staleness check (D24).
        {
            let bases: Vec<(String, i64)> = args
                .get("base_versions")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                        .collect()
                })
                .unwrap_or_default();
            let conn = mcp_studio_core::lock(&self.db);
            let stale =
                repo::commit_stale_check(conn.conn(), workspace_id, tid, &bases).map_err(fail)?;
            if !stale.is_empty() {
                return Err(ToolFailure::new(
                    "stale_reference",
                    serde_json::to_string(&json!({
                        "message": "stale reference: re-read latest plan version before committing",
                        "stale": stale,
                    }))
                    .unwrap_or_default(),
                ));
            }
        }

        let auto_format = args
            .get("format")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let run_diag_gate = ws_gates.lsp_diagnostic_gate
            && args
                .get("check_diagnostics")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| symbol_source_mode.eq_ignore_ascii_case("lsp"));
        let skip_syntax_preflight = args
            .get("skip_syntax_preflight")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&symbol_source_mode)
            .unwrap_or(mcp_studio_ast_engine::SymbolSourceMode::Auto);
        let format_lsp_allowed = if auto_format
            && !matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::TreeSitter)
        {
            self.effective_lsp_allowed(workspace_id, session_id, mode, now)?
        } else {
            false
        };
        let format_lsp_strict = matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp);
        let diag_resolver = if run_diag_gate {
            let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
            Some(
                mcp_studio_ast_engine::CompositeSymbolSource::new(mode, &proj_dir)
                    .with_lsp_allowed(lsp_allowed),
            )
        } else {
            None
        };

        let manifest = repo::parse_ticket_files(&ticket.files_json);
        let prepared_srp = self.prepare_commit_srp_state(
            workspace_id,
            tid,
            session_id,
            &proj_dir,
            &ws_kdir,
            &manifest,
            args,
            now,
        )?;
        let srp_gate_input =
            prepared_srp
                .as_ref()
                .map(|p| crate::virtual_editor::SrpCommitGateInput {
                    cfg: &p.cfg,
                    peers: &p.peers,
                    waivers: &p.waivers,
                });
        let required_public_symbols: Vec<crate::virtual_editor::RequiredPublicSymbol> = {
            let conn = mcp_studio_core::lock(&self.db);
            repo::active_parallel_contract_symbols(conn.conn(), workspace_id, tid)
                .map_err(fail)?
                .into_iter()
                .map(|s| crate::virtual_editor::RequiredPublicSymbol {
                    owner_ticket_id: s.owner_ticket_id,
                    symbol: s.symbol,
                    public_hash: s.public_hash.unwrap_or_default(),
                    origin_paths: s.origin_paths,
                })
                .collect()
        };
        #[cfg(test)]
        let run_parity_gate = ws_gates.commit_parity_gate
            && !self.bypass_commit_parity_for_test.load(Ordering::Relaxed);
        #[cfg(not(test))]
        let run_parity_gate = ws_gates.commit_parity_gate;
        let external_callers = if run_parity_gate {
            self.collect_external_callers_for_ticket(workspace_id, tid, &proj_dir, &manifest)?
        } else {
            std::collections::BTreeMap::new()
        };
        let active_human_approval = if run_parity_gate {
            let conn = mcp_studio_core::lock(&self.db);
            repo::active_parity_human_approval(conn.conn(), workspace_id, tid).map_err(fail)?
        } else {
            None
        };
        let parity_gate_input = crate::virtual_editor::CommitParityGateInput {
            split_mappings: &split_mappings,
            explanations: &parity_explanations,
            external_callers: &external_callers,
            approved_bundle_sha256: active_human_approval
                .as_ref()
                .map(|a| a.bundle_sha256.as_str()),
        };
        // Execute Phase 1 + Phase 2 under `self.virtual_editor`, then release the lock BEFORE
        // handling any rejection/escalation that writes to `self.db` (zero nested locks).
        let commit_result = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.commit_ticket_detailed_with_gates(
                workspace_id,
                &proj_dir,
                tid,
                &manifest,
                crate::virtual_editor::CommitOptions {
                    auto_format,
                    format_lsp_allowed,
                    format_lsp_strict,
                    skip_syntax_preflight,
                    strict_behavior_preserving_refactor,
                    diagnostic_resolver: diag_resolver.as_ref(),
                    required_public_symbols: &required_public_symbols,
                    srp_gate: srp_gate_input.as_ref(),
                    parity_gate: run_parity_gate.then_some(&parity_gate_input),
                },
                now,
            )
        };
        let crate::virtual_editor::CommitTicketOutput {
            entries: committed_entries,
            format_backend,
            srp_report,
            parity_summary,
        } = commit_result.map_err(|e| {
            if let Some(raw_payload) = e.strip_prefix("srp_gate_rejected: ") {
                let mode = prepared_srp
                    .as_ref()
                    .map(|p| p.cfg.mode)
                    .unwrap_or(mcp_studio_core::srp::SrpGateMode::Balanced);
                self.handle_srp_commit_rejection(
                    workspace_id,
                    tid,
                    agent_id,
                    ticket.selected_model_key.as_deref(),
                    mode,
                    raw_payload,
                    now,
                )
            } else if let Some(raw_payload) = e.strip_prefix("commit_parity_rejected: ") {
                self.handle_commit_parity_rejection(
                    workspace_id,
                    tid,
                    agent_id,
                    &commit_comment,
                    raw_payload,
                    now,
                )
            } else if let Some(raw_payload) = e.strip_prefix("commit_parity_escalate_human: ") {
                self.handle_commit_parity_escalation(
                    workspace_id,
                    tid,
                    agent_id,
                    &commit_comment,
                    raw_payload,
                    now,
                )
            } else if let Some(raw_payload) = e.strip_prefix("commit_parity_approval_mismatch: ") {
                self.handle_commit_parity_approval_mismatch(
                    workspace_id,
                    tid,
                    agent_id,
                    active_human_approval.as_ref(),
                    raw_payload,
                    now,
                )
            } else if e.starts_with("refactor_not_behavior_preserving: ") {
                ToolFailure::new("refactor_not_behavior_preserving", e)
            } else if e.starts_with("public_contract_violation: ") {
                ToolFailure::new("public_contract_violation", e)
            } else if e.starts_with("dangling_module_reference: ") {
                ToolFailure::new("dangling_module_reference", e)
            } else {
                ToolFailure::new("commit_failed", e)
            }
        })?;

        let mut provenance_ids: Vec<i64> = Vec::with_capacity(committed_entries.len());
        {
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, tid) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to release ticket locks after buffer.commit",
                        "workspace_id": workspace_id,
                        "ticket_id": tid,
                        "error": e.to_string(),
                    })
                );
            }
            for entry in &committed_entries {
                match entry {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        before_hash,
                        after_hash,
                        before_content,
                        unified_diff,
                        ..
                    } => {
                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            session_id.or(ticket.mcp_session_id.as_deref()),
                            ticket.selected_model_key.as_deref(),
                            path,
                            "published",
                            before_hash,
                            after_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        let abs = proj_dir.join(path);
                        if let Ok(content) = std::fs::read_to_string(&abs) {
                            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&abs);
                            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                                conn.conn(),
                                workspace_id,
                                path,
                                &content,
                                mtime,
                                now,
                            ) {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to reindex file after buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                    }
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        before_content,
                        unified_diff,
                    } => {
                        let empty_hash = mcp_studio_core::editor::diff::sha256_bytes(&[]);
                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                            conn.conn(),
                            workspace_id,
                            tid,
                            agent_id,
                            session_id.or(ticket.mcp_session_id.as_deref()),
                            ticket.selected_model_key.as_deref(),
                            path,
                            "deleted",
                            before_hash,
                            &empty_hash,
                            before_content,
                            unified_diff,
                            now,
                        ) {
                            Ok(prov_id) => provenance_ids.push(prov_id),
                            Err(e) => {
                                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!(
                                    "{}",
                                    json!({
                                        "level": "warn",
                                        "msg": "failed to record delete edit_provenance on buffer.commit",
                                        "workspace_id": workspace_id,
                                        "ticket_id": tid,
                                        "path": path,
                                        "error": e.to_string(),
                                    })
                                );
                            }
                        }
                        if let Err(e) = mcp_studio_storage::symbol_index::remove_file(
                            conn.conn(),
                            workspace_id,
                            path,
                        ) {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to remove deleted file from symbol index after buffer.commit",
                                    "workspace_id": workspace_id,
                                    "ticket_id": tid,
                                    "path": path,
                                    "error": e.to_string(),
                                })
                            );
                        }
                    }
                }
            }
        }

        let (first_path, first_bytes) = committed_entries
            .first()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, bytes, .. } => {
                    (path.clone(), *bytes)
                }
                crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                    (path.clone(), 0)
                }
            })
            .unwrap_or_default();
        let committed_files: Vec<Value> = committed_entries
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                let prov_id = provenance_ids.get(idx).copied();
                match e {
                    crate::virtual_editor::CommittedFileEntry::Published {
                        path,
                        bytes,
                        before_hash,
                        after_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "published",
                        "path": path,
                        "bytes": bytes,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "after_hash": after_hash,
                        "unified_diff": unified_diff,
                    }),
                    crate::virtual_editor::CommittedFileEntry::Deleted {
                        path,
                        before_hash,
                        unified_diff,
                        ..
                    } => json!({
                        "op": "deleted",
                        "path": path,
                        "provenance_id": prov_id,
                        "before_hash": before_hash,
                        "unified_diff": unified_diff,
                    }),
                }
            })
            .collect();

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
            if let Err(e) = mcp_studio_storage::profile::record_workspace_audit_change(
                conn.conn(),
                workspace_id,
                now,
            ) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to record workspace audit change on buffer.commit",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
            }
        }

        // Phase 35 (T-35.2): evaluate cross-workspace contract watchers outside DB lock.
        for entry in &committed_entries {
            if let crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } = entry {
                mcp_studio_ast_engine::close_lsp_document(&proj_dir, path);
            }
        }
        let watcher_paths: Vec<(String, bool)> = committed_entries
            .iter()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, .. } => {
                    (path.clone(), false)
                }
                crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                    (path.clone(), true)
                }
            })
            .collect();
        let contract_watcher_events = crate::contract_watchers_api::evaluate_provider_commit(
            self,
            workspace_id,
            &proj_dir,
            &watcher_paths,
            now,
        );

        let (srp_warnings, srp_waivers_applied) = self.finalize_commit_srp_post_publish(
            workspace_id,
            tid,
            agent_id,
            ticket.selected_model_key.as_deref(),
            prepared_srp.as_ref(),
            &srp_report,
            &committed_entries,
            now,
        );

        let committed_paths: Vec<String> = committed_entries
            .iter()
            .map(|e| match e {
                crate::virtual_editor::CommittedFileEntry::Published { path, .. }
                | crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => path.clone(),
            })
            .collect();
        self.record_commit_parity_audit(
            workspace_id,
            tid,
            agent_id,
            &commit_comment,
            &provenance_ids,
            &committed_paths,
            &parity_summary,
            active_human_approval.as_ref(),
            now,
        );

        let git_outcome = if ws_gates.auto_git_commit {
            self.run_opt_in_auto_git_commit(
                workspace_id,
                tid,
                agent_id,
                &proj_dir,
                &ignored_paths,
                &committed_paths,
                &commit_comment,
                now,
            )
        } else {
            crate::git_ops::AutoGitCommitOutcome::disabled()
        };

        let mut resp = json!({
            "committed": true,
            "ticket_id": tid,
            "comment": commit_comment,
            "bundle_sha256": parity_summary.bundle_sha256,
            "parity_auto_approved": parity_summary.auto_approved,
            "parity_human_approved": parity_summary.human_approved,
            "split_matches_count": parity_summary.split_matches_count,
            "git_committed": git_outcome.committed,
            "git_commit_sha": git_outcome.commit_sha,
            "git_commit_error": git_outcome.error,
            "path": first_path,
            "bytes": first_bytes,
            "syntax_preflight_skipped": skip_syntax_preflight,
            "committed_files": committed_files,
            "excluded_pending": excluded_pending,
            "contract_watcher_events": contract_watcher_events.len(),
            "srp_warnings": srp_warnings,
            "srp_waivers_applied": srp_waivers_applied,
        });
        if let (Some(fb), Some(obj)) = (format_backend, resp.as_object_mut()) {
            obj.insert("format_backend".to_string(), json!(fb));
        }
        Ok(resp)
    }

    pub(in crate::tools) fn handle_virtual_merge(
        &self,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir, ws_kdir, ignored_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws =
                self.load_workspace_required(conn.conn(), workspace_id, "for virtual.merge")?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            (
                PathBuf::from(&ws.project_dir),
                crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir).to_string(),
                ignored,
            )
        };
        let ws_gates = load_effective_workspace_gates(Some(&proj_dir), &ws_kdir)?;

        let (default_comment, per_ticket_comments) = if ws_gates.commit_comment_required {
            parse_merge_comments(args)?
        } else {
            let def = args
                .get("comment")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let mut map = std::collections::HashMap::new();
            if let Some(obj) = args.get("ticket_comments").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        map.insert(k.clone(), s.to_string());
                    }
                }
            }
            (def, map)
        };
        let parity_explanations = parse_parity_explanations(args)?;
        let split_mappings = parse_split_mappings(args)?;

        // Expire overdue virtual sessions to `pending` and freeze them before merging (D28).
        self.run_janitor_tick(now)
            .map_err(|e| ToolFailure::new("db_error", format!("janitor tick failed: {e}")))?;

        let requested: Vec<String> = args
            .get("ticket_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let candidates: Vec<String> = if requested.is_empty() {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            let mut ids = ve.open_ticket_ids(workspace_id);
            ids.sort();
            ids
        } else {
            requested
        };

        let mut merged = Vec::new();
        let mut excluded_pending = Vec::new();
        let mut errors = Vec::new();
        let mut deleted_paths_to_close = Vec::new();
        let mut git_commits = Vec::new();

        for tid in candidates {
            let ticket_opt = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::get_ticket(conn.conn(), workspace_id, &tid).map_err(fail)?
            };
            let Some(t) = ticket_opt else {
                continue;
            };
            if t.state == "pending" {
                {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.freeze_ticket(workspace_id, &tid);
                }
                excluded_pending.push(json!({
                    "ticket_id": tid,
                    "reason": if t.pending_reason.is_empty() { "pending" } else { t.pending_reason.as_str() },
                }));
                continue;
            }
            let st_ok = domain::TicketState::parse(&t.state).is_some_and(|s| s.allows_work());
            if !st_ok {
                continue;
            }

            let ticket_comment = match per_ticket_comments
                .get(&tid)
                .or(default_comment.as_ref())
                .cloned()
            {
                Some(c) => c,
                None if !ws_gates.commit_comment_required => {
                    format!("workspace merge commit for ticket {tid}")
                }
                None => {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!(
                            "commit comment is required for ticket '{tid}' in virtual.merge (supply 'comment' or 'ticket_comments[\"{tid}\"]')"
                        ),
                    ));
                }
            };

            let manifest = repo::parse_ticket_files(&t.files_json);
            let external_callers = if ws_gates.commit_parity_gate {
                self.collect_external_callers_for_ticket(workspace_id, &tid, &proj_dir, &manifest)?
            } else {
                std::collections::BTreeMap::new()
            };
            let active_human_approval = if ws_gates.commit_parity_gate {
                let conn = mcp_studio_core::lock(&self.db);
                repo::active_parity_human_approval(conn.conn(), workspace_id, &tid).map_err(fail)?
            } else {
                None
            };
            let parity_gate_input = crate::virtual_editor::CommitParityGateInput {
                split_mappings: &split_mappings,
                explanations: &parity_explanations,
                external_callers: &external_callers,
                approved_bundle_sha256: active_human_approval
                    .as_ref()
                    .map(|a| a.bundle_sha256.as_str()),
            };
            let commit_res = {
                let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                ve.commit_ticket_detailed_with_gates(
                    workspace_id,
                    &proj_dir,
                    &tid,
                    &manifest,
                    crate::virtual_editor::CommitOptions {
                        parity_gate: ws_gates.commit_parity_gate.then_some(&parity_gate_input),
                        ..crate::virtual_editor::CommitOptions::default()
                    },
                    now,
                )
            };
            match commit_res {
                Ok(crate::virtual_editor::CommitTicketOutput {
                    entries,
                    parity_summary,
                    ..
                }) => {
                    let mut merge_prov_ids: Vec<i64> = Vec::with_capacity(entries.len());
                    let mut merge_paths: Vec<String> = Vec::with_capacity(entries.len());
                    {
                        let conn = mcp_studio_core::lock(&self.db);
                        mcp_studio_storage::commands::invalidate_ticket_verifications(
                            conn.conn(),
                            workspace_id,
                            &tid,
                        )
                        .map_err(|e| {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            ToolFailure::new("db_error", e.to_string())
                        })?;
                        if let Err(e) = repo::release_ticket_locks(conn.conn(), workspace_id, &tid)
                        {
                            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "{}",
                                json!({
                                    "level": "warn",
                                    "msg": "failed to release ticket locks after buffer.merge_pending",
                                    "workspace_id": workspace_id,
                                    "ticket_id": tid,
                                    "error": e.to_string(),
                                })
                            );
                        }
                        for entry in entries {
                            match entry {
                                crate::virtual_editor::CommittedFileEntry::Published {
                                    path,
                                    bytes,
                                    before_hash,
                                    after_hash,
                                    before_content,
                                    unified_diff,
                                } => {
                                    let prov_id =
                                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                                            conn.conn(),
                                            workspace_id,
                                            &tid,
                                            t.owner_agent.as_deref().unwrap_or(""),
                                            t.mcp_session_id.as_deref(),
                                            t.selected_model_key.as_deref(),
                                            &path,
                                            "published",
                                            &before_hash,
                                            &after_hash,
                                            &before_content,
                                            &unified_diff,
                                            now,
                                        ) {
                                            Ok(id) => {
                                                merge_prov_ids.push(id);
                                                Some(id)
                                            }
                                            Err(e) => {
                                                self.metrics
                                                    .persist_errors
                                                    .fetch_add(1, Ordering::Relaxed);
                                                eprintln!(
                                                    "{}",
                                                    json!({
                                                        "level": "warn",
                                                        "msg": "failed to record edit_provenance on buffer.merge_pending",
                                                        "workspace_id": workspace_id,
                                                        "ticket_id": tid,
                                                        "path": path,
                                                        "error": e.to_string(),
                                                    })
                                                );
                                                None
                                            }
                                        };
                                    merge_paths.push(path.clone());
                                    merged.push(json!({
                                        "ticket_id": tid,
                                        "comment": ticket_comment,
                                        "bundle_sha256": parity_summary.bundle_sha256,
                                        "op": "published",
                                        "path": path,
                                        "bytes": bytes,
                                        "provenance_id": prov_id,
                                        "unified_diff": unified_diff,
                                    }));
                                }
                                crate::virtual_editor::CommittedFileEntry::Deleted {
                                    path,
                                    before_hash,
                                    before_content,
                                    unified_diff,
                                } => {
                                    let empty_hash =
                                        mcp_studio_core::editor::diff::sha256_bytes(&[]);
                                    let prov_id =
                                        match mcp_studio_storage::edit_provenance::record_entry_with_session(
                                            conn.conn(),
                                            workspace_id,
                                            &tid,
                                            t.owner_agent.as_deref().unwrap_or(""),
                                            t.mcp_session_id.as_deref(),
                                            t.selected_model_key.as_deref(),
                                            &path,
                                            "deleted",
                                            &before_hash,
                                            &empty_hash,
                                            &before_content,
                                            &unified_diff,
                                            now,
                                        ) {
                                            Ok(id) => {
                                                merge_prov_ids.push(id);
                                                Some(id)
                                            }
                                            Err(e) => {
                                                self.metrics
                                                    .persist_errors
                                                    .fetch_add(1, Ordering::Relaxed);
                                                eprintln!(
                                                    "{}",
                                                    json!({
                                                        "level": "warn",
                                                        "msg": "failed to record delete edit_provenance on buffer.merge_pending",
                                                        "workspace_id": workspace_id,
                                                        "ticket_id": tid,
                                                        "path": path,
                                                        "error": e.to_string(),
                                                    })
                                                );
                                                None
                                            }
                                        };
                                    deleted_paths_to_close.push(path.clone());
                                    merge_paths.push(path.clone());
                                    merged.push(json!({
                                        "ticket_id": tid,
                                        "comment": ticket_comment,
                                        "bundle_sha256": parity_summary.bundle_sha256,
                                        "op": "deleted",
                                        "path": path,
                                        "provenance_id": prov_id,
                                        "unified_diff": unified_diff,
                                    }));
                                }
                            }
                        }
                    }
                    self.record_commit_parity_audit(
                        workspace_id,
                        &tid,
                        agent_id,
                        &ticket_comment,
                        &merge_prov_ids,
                        &merge_paths,
                        &parity_summary,
                        active_human_approval.as_ref(),
                        now,
                    );
                    if ws_gates.auto_git_commit {
                        let git_outcome = self.run_opt_in_auto_git_commit(
                            workspace_id,
                            &tid,
                            agent_id,
                            &proj_dir,
                            &ignored_paths,
                            &merge_paths,
                            &ticket_comment,
                            now,
                        );
                        git_commits.push(json!({
                            "ticket_id": tid,
                            "git_committed": git_outcome.committed,
                            "git_commit_sha": git_outcome.commit_sha,
                            "git_commit_error": git_outcome.error,
                        }));
                    }
                }
                Err(e) => {
                    if let Some(raw_payload) = e.strip_prefix("commit_parity_rejected: ") {
                        let rej = self.handle_commit_parity_rejection(
                            workspace_id,
                            &tid,
                            agent_id,
                            &ticket_comment,
                            raw_payload,
                            now,
                        );
                        errors.push(json!({
                            "ticket_id": tid,
                            "code": rej.code,
                            "error": rej.message,
                            "data": rej.data,
                        }));
                    } else if let Some(raw_payload) =
                        e.strip_prefix("commit_parity_escalate_human: ")
                    {
                        let esc = self.handle_commit_parity_escalation(
                            workspace_id,
                            &tid,
                            agent_id,
                            &ticket_comment,
                            raw_payload,
                            now,
                        );
                        errors.push(json!({
                            "ticket_id": tid,
                            "code": esc.code,
                            "error": esc.message,
                            "data": esc.data,
                        }));
                    } else if let Some(raw_payload) =
                        e.strip_prefix("commit_parity_approval_mismatch: ")
                    {
                        let mm = self.handle_commit_parity_approval_mismatch(
                            workspace_id,
                            &tid,
                            agent_id,
                            active_human_approval.as_ref(),
                            raw_payload,
                            now,
                        );
                        errors.push(json!({
                            "ticket_id": tid,
                            "code": mm.code,
                            "error": mm.message,
                            "data": mm.data,
                        }));
                    } else {
                        errors.push(json!({
                            "ticket_id": tid,
                            "error": e,
                        }));
                    }
                }
            }
        }

        for del_path in deleted_paths_to_close {
            mcp_studio_ast_engine::close_lsp_document(&proj_dir, &del_path);
        }

        // Also include any other workspace tickets currently in `pending` state.
        for extra in self.collect_pending_tickets_json(workspace_id) {
            let extra_id = extra.get("ticket_id").and_then(|v| v.as_str());
            if let Some(eid) = extra_id
                && !excluded_pending
                    .iter()
                    .any(|p| p.get("ticket_id").and_then(|v| v.as_str()) == Some(eid))
            {
                excluded_pending.push(extra);
            }
        }

        Ok(json!({
            "merged": merged,
            "excluded_pending": excluded_pending,
            "errors": errors,
            "git_commits": git_commits,
        }))
    }
}
