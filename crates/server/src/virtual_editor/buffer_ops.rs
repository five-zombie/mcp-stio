//! Buffer lifecycle operations: open, resolve, branch, preview, inspect, freeze, discard.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use mcp_studio_ast_engine::{AstLanguage, render_skeleton_in};
use mcp_studio_core::editor::buffer::DirTrunk;
use mcp_studio_core::editor::stitcher::stitch_buffer;
use mcp_studio_core::tickets::{FileOp, FileTarget};

use super::VirtualEditorManager;
use super::helpers::*;
use super::types::*;

fn normalize_buffer_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut s = replaced.as_str();
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    }
    s.trim_start_matches('/').to_string()
}

impl VirtualEditorManager {
    /// Open (or reopen) a virtual buffer for `(ticket_id, rel_path)` governed by `targets` (`D31`).
    #[allow(clippy::too_many_arguments)] // mirrors virtual session open parameters directly
    pub fn open_buffer(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        owner: &str,
        rel_path: &str,
        targets: &[FileTarget],
        create: Option<bool>,
        now_ms: i64,
    ) -> Result<VirtualSessionInfo, String> {
        if is_knowledges_path(rel_path) {
            let kdir = crate::knowledges::KNOWLEDGES_DIR;
            return Err(format!(
                "virtual:write cannot touch {kdir}/; use knowledge.list / knowledge.read / knowledge.write instead"
            ));
        }
        if targets.is_empty() {
            return Err(format!(
                "path '{rel_path}' is not declared in ticket files manifest"
            ));
        }

        let primary_op = targets[0].op;
        let is_whole_file_delete = targets
            .iter()
            .any(|t| t.op == FileOp::Delete && t.symbol.is_none());
        let is_create_target = targets.iter().any(|t| t.op == FileOp::Create);

        let abs_path = project_dir.join(rel_path);
        let (base_trunk, is_new_file) = match std::fs::read(&abs_path) {
            Ok(bytes) => {
                if is_create_target || create == Some(true) {
                    return Err(format!(
                        "file '{rel_path}' already exists on disk; op 'create' requires a non-existent path"
                    ));
                }
                (bytes, false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if is_whole_file_delete {
                    return Err(format!(
                        "file '{rel_path}' does not exist on disk and cannot be deleted"
                    ));
                }
                if !is_create_target && create == Some(false) {
                    return Err(format!("trunk file '{rel_path}' does not exist"));
                }
                if !is_create_target {
                    return Err(format!(
                        "trunk file '{rel_path}' does not exist; manifest op is '{}', not 'create'",
                        primary_op.as_str()
                    ));
                }
                (Vec::new(), true)
            }
            Err(e) => return Err(format!("failed to read trunk file '{rel_path}': {e}")),
        };

        let ws = self.ensure_workspace(workspace_id, project_dir)?;
        ws.store.tick(now_ms);
        let base_trunk = intern_shared_trunk(ws, rel_path, base_trunk);
        let store_id = session_store_id(ticket_id, rel_path);
        let sess_key = (ticket_id.to_string(), rel_path.to_string());

        // Idempotent reopen of an active session whose disk base is unchanged (e.g. resuming a
        // pending ticket) keeps its composed edits & SSD journal in sync (`I2-A.1`).
        if let Some(existing) = ws.sessions.get_mut(&sess_key)
            && existing.base_trunk.as_ref() == base_trunk.as_ref()
        {
            existing.targets = targets.to_vec();
            existing.staged_delete = is_whole_file_delete;
            existing.frozen = false;
            let existing_base = Arc::clone(&existing.base_trunk);
            ensure_materialized_in(
                &mut ws.store,
                &ws.project_dir,
                &store_id,
                rel_path,
                &existing_base,
            )?;
            return Ok(VirtualSessionInfo {
                ticket_id: ticket_id.to_string(),
                path: rel_path.to_string(),
                owner: owner.to_string(),
                op: primary_op,
                created: existing.is_new_file,
                staged_delete: is_whole_file_delete,
            });
        }

        // Fresh open or reopen after discard/disk change: purge any leftover journal or gate
        // wait entry for this `(ticket_id, rel_path)` so stale units cannot bleed across opens (`I2-A.3`).
        ws.store
            .discard(&store_id)
            .map_err(|e| format!("failed clearing stale buffer journal: {e}"))?;
        ws.pipeline.gate_mut().cancel(rel_path, &store_id, now_ms);

        let trunk = SessionTrunk {
            rel_path,
            base_trunk: &base_trunk,
            fallback: DirTrunk::new(project_dir),
        };
        ws.store
            .open(&store_id, &trunk)
            .map_err(|e| format!("buffer open failed: {e}"))?;
        ws.store
            .begin_file_shared(&store_id, rel_path, Arc::clone(&base_trunk))
            .map_err(|e| format!("buffer begin_file failed: {e}"))?;

        let base_commit_idx = ws.committed_log.get(rel_path).map(|v| v.len()).unwrap_or(0);

        ws.sessions.insert(
            sess_key,
            TicketBufferSession {
                targets: targets.to_vec(),
                base_trunk,
                base_commit_idx,
                edits: Vec::new(),
                is_new_file,
                staged_delete: is_whole_file_delete,
                frozen: false,
            },
        );

        Ok(VirtualSessionInfo {
            ticket_id: ticket_id.to_string(),
            path: rel_path.to_string(),
            owner: owner.to_string(),
            op: primary_op,
            created: is_new_file,
            staged_delete: is_whole_file_delete,
        })
    }

    fn resolve_session_path(
        ws: &WorkspaceVirtualState,
        ticket_id: &str,
        rel_path: Option<&str>,
    ) -> Result<String, String> {
        if let Some(p) = rel_path.map(str::trim).filter(|s| !s.is_empty()) {
            if ws
                .sessions
                .contains_key(&(ticket_id.to_string(), p.to_string()))
            {
                return Ok(p.to_string());
            }
            return Err(format!(
                "no open buffer for ticket '{ticket_id}' on path '{p}'"
            ));
        }
        let paths: Vec<String> = ws
            .sessions
            .keys()
            .filter(|(tid, _)| tid == ticket_id)
            .map(|(_, p)| p.clone())
            .collect();
        match paths.len() {
            0 => Err(format!("no open buffer for ticket '{ticket_id}'")),
            1 => Ok(paths[0].clone()),
            _ => Err(format!(
                "ticket '{ticket_id}' has multiple open file buffers; specify 'path' explicitly"
            )),
        }
    }

    /// Create an isolated Copy-on-Write (`CoW`) virtual branch from an active ticket file buffer.
    pub fn create_branch(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        rel_path: Option<&str>,
        raw_branch: &str,
        now_ms: i64,
    ) -> Result<(String, String), String> {
        let branch = validate_branch_name(raw_branch)?;
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let path = Self::resolve_session_path(ws, ticket_id, rel_path)?;
        let sess = ws
            .sessions
            .get(&(ticket_id.to_string(), path.clone()))
            .ok_or_else(|| format!("no open buffer for ticket '{ticket_id}' on '{path}'"))?
            .clone();
        if sess.frozen {
            return Err("buffer is frozen because ticket is pending".to_string());
        }
        if sess.staged_delete {
            return Err(format!(
                "file '{path}' is staged for whole-file delete and cannot be branched"
            ));
        }
        let key = (ticket_id.to_string(), path.clone(), branch.clone());
        if ws.branches.contains_key(&key) {
            return Err(format!(
                "branch '{branch}' already exists for ticket '{ticket_id}' on '{path}'"
            ));
        }

        ws.store.tick(now_ms);
        let src_id = session_store_id(ticket_id, &path);
        let dst_id = branch_store_id(ticket_id, &path, &branch);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &src_id,
            &path,
            &sess.base_trunk,
        )?;
        ws.store
            .branch(&src_id, &dst_id)
            .map_err(|e| format!("buffer branch failed: {e}"))?;
        ws.branches.insert(key, sess);
        Ok((branch, path))
    }

    /// Drop a CoW virtual branch and discard its RAM/journal state without residue.
    pub fn drop_branch(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        rel_path: Option<&str>,
        raw_branch: &str,
    ) -> Result<bool, String> {
        let branch = validate_branch_name(raw_branch)?;
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let path = match rel_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p.to_string(),
            None => {
                let matches: Vec<String> = ws
                    .branches
                    .keys()
                    .filter(|(tid, _, b)| tid == ticket_id && b == &branch)
                    .map(|(_, p, _)| p.clone())
                    .collect();
                match matches.len() {
                    0 => {
                        return Err(format!(
                            "branch '{branch}' not found for ticket '{ticket_id}'"
                        ));
                    }
                    1 => matches[0].clone(),
                    _ => {
                        return Err(format!(
                            "branch '{branch}' exists on multiple files for ticket '{ticket_id}'; specify 'path'"
                        ));
                    }
                }
            }
        };
        let removed = ws
            .branches
            .remove(&(ticket_id.to_string(), path.clone(), branch.clone()))
            .is_some();
        if !removed {
            return Err(format!(
                "branch '{branch}' not found for ticket '{ticket_id}' on '{path}'"
            ));
        }
        let dst_id = branch_store_id(ticket_id, &path, &branch);
        ws.store
            .discard(&dst_id)
            .map_err(|e| format!("branch discard failed: {e}"))?;
        prune_orphan_committed_logs(ws);
        Ok(true)
    }

    /// Promote a CoW virtual branch into the ticket's primary buffer session for that path.
    pub fn promote_branch(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        rel_path: Option<&str>,
        raw_branch: &str,
        now_ms: i64,
    ) -> Result<(String, usize), String> {
        let branch = validate_branch_name(raw_branch)?;
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let path = match rel_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p.to_string(),
            None => {
                let matches: Vec<String> = ws
                    .branches
                    .keys()
                    .filter(|(tid, _, b)| tid == ticket_id && b == &branch)
                    .map(|(_, p, _)| p.clone())
                    .collect();
                match matches.len() {
                    0 => {
                        return Err(format!(
                            "branch '{branch}' not found for ticket '{ticket_id}'"
                        ));
                    }
                    1 => matches[0].clone(),
                    _ => {
                        return Err(format!(
                            "branch '{branch}' exists on multiple files for ticket '{ticket_id}'; specify 'path'"
                        ));
                    }
                }
            }
        };
        let branch_sess = ws
            .branches
            .remove(&(ticket_id.to_string(), path.clone(), branch.clone()))
            .ok_or_else(|| {
                format!("branch '{branch}' not found for ticket '{ticket_id}' on '{path}'")
            })?;
        if branch_sess.frozen {
            return Err("branch is frozen because ticket is pending".to_string());
        }

        ws.store.tick(now_ms);
        let src_id = session_store_id(ticket_id, &path);
        let dst_id = branch_store_id(ticket_id, &path, &branch);
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &dst_id,
            &path,
            &branch_sess.base_trunk,
        )?;
        ws.store
            .discard(&src_id)
            .map_err(|e| format!("failed replacing primary buffer: {e}"))?;
        ws.store
            .branch(&dst_id, &src_id)
            .map_err(|e| format!("failed promoting branch buffer: {e}"))?;
        ws.store
            .discard(&dst_id)
            .map_err(|e| format!("failed cleaning promoted branch journal: {e}"))?;

        let edit_count = branch_sess.edits.len();
        ws.sessions
            .insert((ticket_id.to_string(), path.clone()), branch_sess);
        Ok((path, edit_count))
    }

    /// Apply a raw byte-range patch to an open ticket file buffer (or CoW branch).
    /// Enforces `FileTarget` bounds and guards against accidental `start=0, end=0` prepends
    /// on non-empty `update` buffers unless `allow_prepend` is explicitly `true` (`I2-A.2`).
    /// Materialize current buffer (or CoW branch) contents without touching disk using the exact
    /// same deterministic [`stitch_buffer`] function used by `buffer.commit` (`I2-A.1`).
    pub fn preview_buffer(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
    ) -> Result<String, String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let (store_id, sess) = match &branch_name {
            Some(b) => {
                let Some(sess) = ws
                    .branches
                    .get(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                    .cloned()
                else {
                    return Err(format!(
                        "branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'"
                    ));
                };
                (branch_store_id(ticket_id, rel_path, b), sess)
            }
            None => {
                let Some(sess) = ws
                    .sessions
                    .get(&(ticket_id.to_string(), rel_path.to_string()))
                    .cloned()
                else {
                    return Err(format!(
                        "no open buffer for ticket '{ticket_id}' on '{rel_path}'"
                    ));
                };
                if sess.staged_delete {
                    return Err(format!(
                        "file '{rel_path}' is staged for atomic deletion (op: 'delete')"
                    ));
                }
                (session_store_id(ticket_id, rel_path), sess)
            }
        };
        ensure_materialized_in(
            &mut ws.store,
            &ws.project_dir,
            &store_id,
            rel_path,
            &sess.base_trunk,
        )?;
        // Touch LRU timestamp in BufferStore so active previewed buffers stay hot.
        ws.store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer preview failed: {e}"))?;
        let bytes = stitch_session_bytes(ws, rel_path, &sess)
            .map_err(|e| format!("buffer preview failed: {e}"))?;
        String::from_utf8(bytes).map_err(|_| "buffer content is not valid UTF-8".to_string())
    }

    /// Return `(is_new_file, before_text, after_text)` for an active buffer or CoW branch
    /// so non-blocking `srp_hints` can run diff-only ratchet checks outside the VE lock (`T-43.5`).
    pub fn buffer_before_and_after(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
    ) -> Result<(bool, String, String), String> {
        let branch_name = match branch {
            Some(b) if !b.trim().is_empty() => Some(validate_branch_name(b)?),
            _ => None,
        };
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let sess = match &branch_name {
            Some(b) => ws
                .branches
                .get(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                .cloned()
                .ok_or_else(|| {
                    format!("branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'")
                })?,
            None => {
                let s = ws
                    .sessions
                    .get(&(ticket_id.to_string(), rel_path.to_string()))
                    .cloned()
                    .ok_or_else(|| {
                        format!("no open buffer for ticket '{ticket_id}' on '{rel_path}'")
                    })?;
                if s.staged_delete {
                    return Err(format!(
                        "file '{rel_path}' is staged for atomic deletion (op: 'delete')"
                    ));
                }
                s
            }
        };
        let before_text = String::from_utf8_lossy(&sess.base_trunk).into_owned();
        let after_bytes = stitch_session_bytes(ws, rel_path, &sess)
            .map_err(|e| format!("buffer stitch failed: {e}"))?;
        let after_text = String::from_utf8(after_bytes)
            .map_err(|_| "buffer content is not valid UTF-8".to_string())?;
        Ok((sess.is_new_file, before_text, after_text))
    }

    /// Materialize a token-saving AST skeleton (`{ /* ... */ }`) of the current buffer.
    pub fn preview_buffer_skeleton(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
    ) -> Result<String, String> {
        let content = self.preview_buffer(workspace_id, ticket_id, branch, rel_path)?;
        let Some(lang) = AstLanguage::from_path(rel_path) else {
            return Ok(content);
        };
        render_skeleton_in(&content, lang).map_err(|e| format!("skeleton render failed: {e}"))
    }

    pub fn open_ticket_ids(&self, workspace_id: &str) -> Vec<String> {
        self.workspaces
            .get(workspace_id)
            .map(|ws| {
                let uniq: BTreeSet<String> =
                    ws.sessions.keys().map(|(tid, _)| tid.clone()).collect();
                uniq.into_iter().collect()
            })
            .unwrap_or_default()
    }

    /// Return all open relative paths currently staged for `(workspace_id, ticket_id)`.
    pub fn open_paths_for_ticket(&self, workspace_id: &str, ticket_id: &str) -> Vec<String> {
        self.workspaces
            .get(workspace_id)
            .map(|ws| {
                ws.sessions
                    .keys()
                    .filter(|(tid, _)| tid == ticket_id)
                    .map(|(_, path)| path.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Estimate memory bytes required to materialize and diff open virtual buffers for `ticket_id` (`D48`).
    pub fn estimate_ticket_buffer_bytes(&self, workspace_id: &str, ticket_id: &str) -> u64 {
        const MIN_DIFF_CLAIM_BYTES: u64 = 4_096;
        let Some(ws) = self.workspaces.get(workspace_id) else {
            return MIN_DIFF_CLAIM_BYTES;
        };
        let total: u64 = ws
            .sessions
            .iter()
            .filter(|((tid, _), _)| tid == ticket_id)
            .map(|(_, sess)| {
                (sess.base_trunk.len() as u64)
                    .saturating_mul(2)
                    .saturating_add(estimate_edits_bytes(&sess.edits))
            })
            .sum();
        total.max(MIN_DIFF_CLAIM_BYTES)
    }

    /// Materialize `(before_text, after_text)` pairs for all active virtual buffer sessions of `(workspace_id, ticket_id)` (`F33`).
    pub fn inspect_ticket_buffers(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
    ) -> Result<Vec<TicketBufferInspection>, String> {
        let Some(ws) = self.workspaces.get_mut(workspace_id) else {
            return Ok(Vec::new());
        };
        let mut paths: Vec<String> = ws
            .sessions
            .keys()
            .filter(|(tid, _)| tid == ticket_id)
            .map(|(_, p)| p.clone())
            .collect();
        paths.sort();

        let mut out = Vec::with_capacity(paths.len());
        for rel_path in paths {
            let Some(sess) = ws
                .sessions
                .get(&(ticket_id.to_string(), rel_path.clone()))
                .cloned()
            else {
                continue;
            };
            let before_text = String::from_utf8_lossy(&sess.base_trunk).into_owned();
            if sess.staged_delete {
                out.push(TicketBufferInspection {
                    path: rel_path,
                    op: "delete".to_string(),
                    is_new_file: false,
                    staged_delete: true,
                    frozen: sess.frozen,
                    edit_count: sess.edits.len(),
                    before_text,
                    after_text: String::new(),
                });
                continue;
            }
            let store_id = session_store_id(ticket_id, &rel_path);
            ensure_materialized_in(
                &mut ws.store,
                &ws.project_dir,
                &store_id,
                &rel_path,
                &sess.base_trunk,
            )?;
            let after_bytes = match stitch_session_bytes(ws, &rel_path, &sess) {
                Ok(bytes) => bytes,
                Err(_) => stitch_buffer(
                    &sess.base_trunk,
                    &[],
                    &sess.edits,
                    AstLanguage::from_path(&rel_path),
                )
                .map_err(|e| format!("buffer preview failed on '{rel_path}': {e}"))?,
            };
            let after_text = String::from_utf8_lossy(&after_bytes).into_owned();
            let op = if sess.is_new_file { "create" } else { "update" };
            out.push(TicketBufferInspection {
                path: rel_path,
                op: op.to_string(),
                is_new_file: sess.is_new_file,
                staged_delete: false,
                frozen: sess.frozen,
                edit_count: sess.edits.len(),
                before_text,
                after_text,
            });
        }
        Ok(out)
    }

    /// Deterministic fingerprint of uncommitted virtual buffer edits/deletes for `(workspace_id, ticket_id)`.
    pub fn ticket_dirty_stamp(&self, workspace_id: &str, ticket_id: &str) -> String {
        let Some(ws) = self.workspaces.get(workspace_id) else {
            return "clean".to_string();
        };
        let mut parts: Vec<String> = ws
            .sessions
            .iter()
            .filter(|((tid, _), _)| tid == ticket_id)
            .map(|((_, path), sess)| {
                format!(
                    "{path}:{}:{}",
                    sess.edits.len(),
                    u8::from(sess.staged_delete)
                )
            })
            .collect();
        if parts.is_empty() {
            return "clean".to_string();
        }
        parts.sort();
        parts.join("|")
    }

    /// Return sorted normalized target paths where `ticket_id` still holds an open virtual
    /// buffer session, CoW branch, or on-disk `.journal` file (`AUD-D40-02`).
    ///
    /// Scans on-disk journals even when `workspace_id` is not loaded in memory yet
    /// (e.g., immediately after a server restart). Fails closed on journal scan or decode errors.
    pub fn open_target_buffers_for_ticket(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        target_paths: &[String],
    ) -> Result<Vec<String>, String> {
        let target_set: BTreeSet<String> = target_paths
            .iter()
            .map(|p| normalize_buffer_rel_path(p))
            .filter(|p| !p.is_empty())
            .collect();
        if target_set.is_empty() {
            return Ok(Vec::new());
        }

        let mut dirty: BTreeSet<String> = BTreeSet::new();
        let prefix = format!("{ticket_id}__f__");
        let journal_stems = if let Some(ws) = self.workspaces.get(workspace_id) {
            for (tid, path) in ws.sessions.keys() {
                if tid == ticket_id {
                    let norm = normalize_buffer_rel_path(path);
                    if target_set.contains(&norm) {
                        dirty.insert(norm);
                    }
                }
            }
            for (tid, path, _) in ws.branches.keys() {
                if tid == ticket_id {
                    let norm = normalize_buffer_rel_path(path);
                    if target_set.contains(&norm) {
                        dirty.insert(norm);
                    }
                }
            }
            ws.store
                .journal_keys_with_prefix(&prefix)
                .map_err(|e| format!("failed inspecting buffer journals: {e}"))?
        } else {
            mcp_studio_core::editor::buffer::list_journal_keys_with_prefix(
                &self.journal_root,
                workspace_id,
                &prefix,
            )
            .map_err(|e| format!("failed inspecting buffer journals: {e}"))?
        };

        for stem in journal_stems {
            let Some(rest) = stem.strip_prefix(&prefix) else {
                continue;
            };
            // Hex-encoded relative paths contain only [0-9a-f], so `__br__` unambiguously marks a branch.
            let encoded_path = rest.split("__br__").next().unwrap_or(rest);
            let bytes = hex::decode(encoded_path).map_err(|e| {
                format!("corrupt buffer journal key '{stem}' for ticket '{ticket_id}': {e}")
            })?;
            let raw_path = String::from_utf8(bytes).map_err(|e| {
                format!("non-UTF-8 buffer journal path in '{stem}' for ticket '{ticket_id}': {e}")
            })?;
            let norm = normalize_buffer_rel_path(&raw_path);
            if target_set.contains(&norm) {
                dirty.insert(norm);
            }
        }

        Ok(dirty.into_iter().collect())
    }

    /// Return cheap `Arc` snapshots of `(path, base_trunk)` for all open non-delete virtual
    /// sessions owned by `ticket_id`, allowing callers to inspect baseline symbols outside locks.
    pub fn ticket_open_base_trunks(
        &self,
        workspace_id: &str,
        ticket_id: &str,
    ) -> Vec<(String, Arc<[u8]>)> {
        let Some(ws) = self.workspaces.get(workspace_id) else {
            return Vec::new();
        };
        let mut out: Vec<(String, Arc<[u8]>)> = ws
            .sessions
            .iter()
            .filter(|((tid, _), _)| tid == ticket_id)
            .map(|((_, path), sess)| (path.clone(), Arc::clone(&sess.base_trunk)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Compute the exact deterministic `bundle_sha256` across all staged non-delete virtual
    /// buffers and manifest whole-file deletes for `(workspace_id, ticket_id)` (`F44` / `T-44.5`).
    ///
    /// Uses the exact same stitching and entry ordering as Phase-1 `prepare_phase1_parity`,
    /// guaranteeing 100% byte identity for human parity approval verification. Returns `Ok(None)`
    /// when no staged buffer or whole-file delete exists for `ticket_id`.
    pub fn compute_ticket_bundle_sha256(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        manifest: &[FileTarget],
    ) -> Result<Option<String>, String> {
        let mut whole_file_deletes: Vec<String> = manifest
            .iter()
            .filter(|t| t.op == FileOp::Delete && t.symbol.is_none())
            .map(|t| t.path.clone())
            .collect();
        whole_file_deletes.sort();
        whole_file_deletes.dedup();

        let Some(ws) = self.workspaces.get_mut(workspace_id) else {
            if whole_file_deletes.is_empty() {
                return Ok(None);
            }
            let entries: Vec<mcp_studio_core::commit_parity::BundleFileEntry<'_>> =
                whole_file_deletes
                    .iter()
                    .map(|p| mcp_studio_core::commit_parity::BundleFileEntry {
                        path: p.as_str(),
                        deleted: true,
                        bytes: &[],
                    })
                    .collect();
            return Ok(Some(mcp_studio_core::commit_parity::compute_bundle_sha256(
                &entries,
            )));
        };

        let mut ticket_paths: Vec<String> = ws
            .sessions
            .keys()
            .filter(|(tid, _)| tid == ticket_id)
            .map(|(_, p)| p.clone())
            .collect();
        ticket_paths.sort();

        if ticket_paths.is_empty() && whole_file_deletes.is_empty() {
            return Ok(None);
        }

        let mut owned_stitched: Vec<(String, Vec<u8>)> = Vec::with_capacity(ticket_paths.len());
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
            let store_id = session_store_id(ticket_id, path);
            ensure_materialized_in(
                &mut ws.store,
                &ws.project_dir,
                &store_id,
                path,
                &sess.base_trunk,
            )?;
            let stitched = stitch_session_bytes(ws, path, &sess)
                .map_err(|e| format!("failed stitching '{path}' for bundle hash: {e}"))?;
            owned_stitched.push((path.clone(), stitched));
        }

        let mut entries: Vec<mcp_studio_core::commit_parity::BundleFileEntry<'_>> =
            Vec::with_capacity(owned_stitched.len() + whole_file_deletes.len());
        for (path, bytes) in &owned_stitched {
            entries.push(mcp_studio_core::commit_parity::BundleFileEntry {
                path: path.as_str(),
                deleted: false,
                bytes: bytes.as_slice(),
            });
        }
        for del_path in &whole_file_deletes {
            entries.push(mcp_studio_core::commit_parity::BundleFileEntry {
                path: del_path.as_str(),
                deleted: true,
                bytes: &[],
            });
        }
        Ok(Some(mcp_studio_core::commit_parity::compute_bundle_sha256(
            &entries,
        )))
    }

    pub fn freeze_ticket(&mut self, workspace_id: &str, ticket_id: &str) {
        if let Some(ws) = self.workspaces.get_mut(workspace_id) {
            for ((tid, _), sess) in ws.sessions.iter_mut() {
                if tid == ticket_id {
                    sess.frozen = true;
                }
            }
            for ((tid, _, _), sess) in ws.branches.iter_mut() {
                if tid == ticket_id {
                    sess.frozen = true;
                }
            }
        }
    }

    pub fn unfreeze_ticket(&mut self, workspace_id: &str, ticket_id: &str) {
        if let Some(ws) = self.workspaces.get_mut(workspace_id) {
            for ((tid, _), sess) in ws.sessions.iter_mut() {
                if tid == ticket_id {
                    sess.frozen = false;
                }
            }
            for ((tid, _, _), sess) in ws.branches.iter_mut() {
                if tid == ticket_id {
                    sess.frozen = false;
                }
            }
        }
    }

    /// Discard all open file buffers, CoW branches, stale/orphan journals, and gate waits
    /// for `ticket_id` (`I2-A.3`).
    pub fn discard_buffer(&mut self, workspace_id: &str, ticket_id: &str) -> Result<(), String> {
        if let Some(ws) = self.workspaces.get_mut(workspace_id) {
            let paths: Vec<String> = ws
                .sessions
                .keys()
                .filter(|(tid, _)| tid == ticket_id)
                .map(|(_, p)| p.clone())
                .collect();
            for p in &paths {
                ws.sessions.remove(&(ticket_id.to_string(), p.clone()));
                let sid = session_store_id(ticket_id, p);
                ws.pipeline.gate_mut().cancel(p, &sid, 0);
                ws.store
                    .discard(&sid)
                    .map_err(|e| format!("buffer discard failed: {e}"))?;
            }
            let branch_keys: Vec<(String, String)> = ws
                .branches
                .keys()
                .filter(|(tid, _, _)| tid == ticket_id)
                .map(|(_, p, b)| (p.clone(), b.clone()))
                .collect();
            for (p, b) in branch_keys {
                ws.branches
                    .remove(&(ticket_id.to_string(), p.clone(), b.clone()));
                // Best-effort branch journal cleanup when discarding parent ticket.
                if let Err(e) = ws.store.discard(&branch_store_id(ticket_id, &p, &b)) {
                    eprintln!(
                        "mcp-studio: failed to discard branch journal for {ticket_id}/{p}@{b}: {e}"
                    );
                }
            }
            // Purge any orphan on-disk journals and lingering gate waiters for this ticket.
            let prefix = format!("{ticket_id}__f__");
            ws.pipeline.gate_mut().cancel_prefix(&prefix, 0);
            if let Err(e) = ws.store.discard_prefix(&prefix) {
                eprintln!(
                    "mcp-studio: failed to purge orphan journals for ticket {ticket_id}: {e}"
                );
            }
            prune_orphan_committed_logs(ws);
        }
        Ok(())
    }

    /// Discard a single open file buffer (`rel_path`), its CoW branches, journal, and gate waits
    /// for `ticket_id`. Returns `true` if `ticket_id` still has other open buffers (`I2-A.3`).
    pub fn discard_buffer_path(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        rel_path: &str,
    ) -> Result<bool, String> {
        let Some(ws) = self.workspaces.get_mut(workspace_id) else {
            return Ok(false);
        };
        ws.sessions
            .remove(&(ticket_id.to_string(), rel_path.to_string()));
        let sid = session_store_id(ticket_id, rel_path);
        ws.pipeline.gate_mut().cancel(rel_path, &sid, 0);
        ws.store
            .discard(&sid)
            .map_err(|e| format!("buffer discard failed: {e}"))?;

        let branch_names: Vec<String> = ws
            .branches
            .keys()
            .filter(|(tid, p, _)| tid == ticket_id && p == rel_path)
            .map(|(_, _, b)| b.clone())
            .collect();
        for b in branch_names {
            ws.branches
                .remove(&(ticket_id.to_string(), rel_path.to_string(), b.clone()));
            if let Err(e) = ws.store.discard(&branch_store_id(ticket_id, rel_path, &b)) {
                eprintln!(
                    "mcp-studio: failed to discard branch journal for {ticket_id}/{rel_path}@{b}: {e}"
                );
            }
        }
        let branch_prefix = format!("{sid}__br__");
        if let Err(e) = ws.store.discard_prefix(&branch_prefix) {
            eprintln!(
                "mcp-studio: failed to purge orphan branch journals for {ticket_id}/{rel_path}: {e}"
            );
        }
        prune_orphan_committed_logs(ws);
        let has_remaining = ws.sessions.keys().any(|(tid, _)| tid == ticket_id);
        Ok(has_remaining)
    }
}
