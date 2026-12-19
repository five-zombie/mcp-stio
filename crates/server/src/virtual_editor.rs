//! Virtual Editor Runtime wired to MCP tools (`buffer.*`, `symbol.*`, `virtual.merge`,
//! Phase 9 / D28 / T-9.4-T-9.5 + Phase 10 / D30 / T-10.2 & T-10.4 + Phase 11 / D31 / T-11.4-T-11.5).
//!
//! Wraps `BufferStore`, `CommitPipeline`, and AST `symbol::plan_*` per workspace:
//! - Maintains multi-file per-ticket virtual sessions keyed by `(ticket_id, path)` (`T-11.4`)
//! - Enforces declarative `FileTarget` bounds (`create`, `update`, `delete`, symbol-level vs file-level)
//! - Supports Copy-on-Write (`CoW`) virtual branches keyed by `(ticket_id, path, branch)` (`T-10.2`)
//! - Tracks committed edits per file so concurrent non-overlapping tickets stitch cleanly
//! - Runs syntax preflight on `.rs` files (and UTF-8 check on other files) before atomic publish
//! - Executes atomic file deletion (`op: "delete"`, `symbol: None`) through `QuiesceGate` (`T-11.5`)
//! - Normalizes line endings (`native` / `lf` / `crlf`, `T-10.4`)
//! - Freezes buffers when a ticket transitions to `pending` so no expired session can write disk.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use mcp_studio_ast_engine::{
    AstLanguage, AstTransformMatch, CompositeSymbolSource, ast_transform_in, enclosing_symbol_in,
    extract_file_index, render_skeleton_in,
};
use mcp_studio_core::editor::buffer::{
    BufferConfig, BufferStore, DirTrunk, TrunkSource, safe_relative,
};
use mcp_studio_core::editor::commit::{
    CommitOutcome, CommitPipeline, CommitRequest, LineEnding, publish_atomic,
};
use mcp_studio_core::editor::diff::{
    CompactDiff, SnippetPatchOutcome, apply_snippet_patch, build_unified_diff, sha256_bytes,
};
use mcp_studio_core::editor::preflight::syntax_preflight_in;
use mcp_studio_core::editor::stitcher::{BlockEdit, compose_live_edit, stitch_buffer};
use mcp_studio_core::editor::symbol::{
    InsertPosition, plan_delete_in, plan_insert_in, plan_rename_in, plan_replace_in,
};
use mcp_studio_core::resources::PressureLevel;
use mcp_studio_core::tickets::{FileOp, FileTarget};
use mcp_studio_storage::edit_provenance::ProvenanceEntry;

const DEFAULT_HOLD_TIMEOUT_MS: i64 = 5_000;

#[derive(Debug, Clone)]
pub struct VirtualSessionInfo {
    pub ticket_id: String,
    pub path: String,
    pub owner: String,
    pub op: FileOp,
    pub created: bool,
    pub staged_delete: bool,
}

/// Read-only snapshot of an open virtual buffer session for Dashboard Unified Diff inspection (`F33`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketBufferInspection {
    pub path: String,
    pub op: String,
    pub is_new_file: bool,
    pub staged_delete: bool,
    pub frozen: bool,
    pub edit_count: usize,
    pub before_text: String,
    pub after_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommittedFileEntry {
    Published {
        path: String,
        bytes: usize,
        before_hash: String,
        after_hash: String,
        before_content: String,
        unified_diff: String,
    },
    Deleted {
        path: String,
        before_hash: String,
        before_content: String,
        unified_diff: String,
    },
}

#[derive(Debug, Clone)]
pub struct PatchBufferOutput {
    pub edit_count: usize,
    pub patch_bytes: usize,
    pub target_bytes: usize,
    pub diff: CompactDiff,
}

#[derive(Debug, Clone)]
pub enum SymbolOp {
    Replace {
        symbol: String,
        new_content: String,
    },
    Insert {
        symbol: String,
        position: InsertPosition,
        text: String,
    },
    Rename {
        old_name: String,
        new_name: String,
    },
    Delete {
        symbol: String,
        force: bool,
    },
}

/// Execution flags for [`VirtualEditorManager::commit_ticket`] (`I2-B.2`).
#[derive(Default)]
pub struct CommitOptions<'a> {
    pub auto_format: bool,
    pub skip_syntax_preflight: bool,
    pub diagnostic_resolver: Option<&'a CompositeSymbolSource>,
}

/// Summary of memory reclaimed during a [`VirtualEditorManager::reclaim`] pass (`D48`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtualEditorReclaimStats {
    pub idle_evicted: usize,
    pub budget_evicted: usize,
    pub committed_logs_pruned: usize,
    pub freed_bytes: u64,
}

#[derive(Clone)]
struct TicketBufferSession {
    targets: Vec<FileTarget>,
    base_trunk: Arc<[u8]>,
    base_commit_idx: usize,
    edits: Vec<BlockEdit>,
    is_new_file: bool,
    staged_delete: bool,
    frozen: bool,
}

impl TicketBufferSession {
    fn has_whole_file_write(&self) -> bool {
        self.targets
            .iter()
            .any(|t| matches!(t.op, FileOp::Create | FileOp::Update) && t.symbol.is_none())
    }

    fn allowed_update_symbols(&self) -> Vec<&str> {
        self.targets
            .iter()
            .filter(|t| t.op == FileOp::Update)
            .filter_map(|t| t.symbol.as_deref())
            .collect()
    }

    fn allowed_delete_symbols(&self) -> Vec<&str> {
        self.targets
            .iter()
            .filter(|t| t.op == FileOp::Delete)
            .filter_map(|t| t.symbol.as_deref())
            .collect()
    }
}

struct WorkspaceVirtualState {
    project_dir: PathBuf,
    store: BufferStore,
    pipeline: CommitPipeline,
    /// Multi-file virtual sessions keyed by `(ticket_id, rel_path)` (`T-11.4`).
    sessions: HashMap<(String, String), TicketBufferSession>,
    /// Copy-on-Write virtual branches keyed by `(ticket_id, rel_path, branch_name)`.
    branches: HashMap<(String, String, String), TicketBufferSession>,
    /// Chronological edits committed per relative path (for multi-agent rebasing).
    committed_log: HashMap<String, Vec<BlockEdit>>,
    /// Deduplicated immutable base trunks keyed by `(rel_path, sha256_hex)` so multiple
    /// concurrent tickets opening the same file version share one `Arc<[u8]>` allocation (`D48`).
    shared_trunks: HashMap<(String, String), Weak<[u8]>>,
}

/// Trunk source used for transparent reload of an evicted buffer from its session's exact
/// `base_trunk` + SSD delta journal (immune to later commits on disk by other tickets).
struct SessionTrunk<'a> {
    rel_path: &'a str,
    base_trunk: &'a [u8],
    fallback: DirTrunk,
}

impl TrunkSource for SessionTrunk<'_> {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        if path == self.rel_path {
            Some(self.base_trunk.to_vec())
        } else {
            self.fallback.read(path)
        }
    }
}

fn ensure_materialized_in(
    store: &mut BufferStore,
    project_dir: &Path,
    store_id: &str,
    rel_path: &str,
    base_trunk: &[u8],
) -> Result<(), String> {
    if !store.is_materialized(store_id, rel_path) {
        let trunk = SessionTrunk {
            rel_path,
            base_trunk,
            fallback: DirTrunk::new(project_dir),
        };
        store
            .open(store_id, &trunk)
            .map_err(|e| format!("buffer reload failed: {e}"))?;
    }
    Ok(())
}

fn intern_shared_trunk(
    ws: &mut WorkspaceVirtualState,
    rel_path: &str,
    bytes: Vec<u8>,
) -> Arc<[u8]> {
    let hash = sha256_bytes(&bytes);
    let key = (rel_path.to_string(), hash);
    if let Some(existing) = ws.shared_trunks.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let arc: Arc<[u8]> = Arc::from(bytes);
    ws.shared_trunks.insert(key, Arc::downgrade(&arc));
    arc
}

fn estimate_edits_bytes(edits: &[BlockEdit]) -> u64 {
    edits
        .iter()
        .map(|e| {
            (e.ticket_id.len()
                + e.block.len()
                + e.replacement.len()
                + std::mem::size_of::<BlockEdit>()) as u64
        })
        .sum()
}

fn workspace_ram_bytes_in(ws: &WorkspaceVirtualState) -> u64 {
    let mut seen_ptrs: HashSet<usize> = HashSet::new();
    let mut total = ws.store.ram_used_tracking(&mut seen_ptrs);

    for sess in ws.sessions.values().chain(ws.branches.values()) {
        let ptr = Arc::as_ptr(&sess.base_trunk) as *const u8 as usize;
        if seen_ptrs.insert(ptr) {
            total = total.saturating_add(sess.base_trunk.len() as u64);
        }
        total = total.saturating_add(estimate_edits_bytes(&sess.edits));
    }

    for (path, log) in &ws.committed_log {
        total = total.saturating_add(path.len() as u64);
        total = total.saturating_add(estimate_edits_bytes(log));
    }
    total
}

fn prune_orphan_committed_logs(ws: &mut WorkspaceVirtualState) -> usize {
    ws.shared_trunks.retain(|_, weak| weak.strong_count() > 0);
    if ws.committed_log.is_empty() {
        return 0;
    }
    let active_paths: HashSet<&str> = ws
        .sessions
        .keys()
        .map(|(_, p)| p.as_str())
        .chain(ws.branches.keys().map(|(_, p, _)| p.as_str()))
        .collect();
    let before = ws.committed_log.len();
    ws.committed_log
        .retain(|path, _| active_paths.contains(path.as_str()));
    before.saturating_sub(ws.committed_log.len())
}

/// Unified pure stitching entrypoint shared by `buffer.preview`, `inspect_ticket_buffers`,
/// and `buffer.commit` (`I2-A.1`), guaranteeing 100% byte identity between preview and commit.
fn stitch_session_bytes(
    ws: &WorkspaceVirtualState,
    rel_path: &str,
    sess: &TicketBufferSession,
) -> Result<Vec<u8>, String> {
    let committed_since_base: &[BlockEdit] = ws
        .committed_log
        .get(rel_path)
        .and_then(|log| log.get(sess.base_commit_idx..))
        .unwrap_or(&[]);
    let detected_lang = AstLanguage::from_path(rel_path);
    stitch_buffer(
        &sess.base_trunk,
        committed_since_base,
        &sess.edits,
        detected_lang,
    )
    .map_err(|e| e.to_string())
}

/// Clean up pins, gate waits, and any stale/uncommitted `committed_log` entries belonging to
/// `ticket_id` after a failed preflight/commit rollback (`I2-A.3`).
fn purge_failed_commit_state(
    ws: &mut WorkspaceVirtualState,
    ticket_id: &str,
    ticket_paths: &[String],
    now_ms: i64,
) {
    for path in ticket_paths {
        let sid = session_store_id(ticket_id, path);
        ws.pipeline.gate_mut().cancel(path, &sid, now_ms);
        if ws.store.paths(&sid).is_ok()
            && let Err(e) = ws.store.set_pinned(&sid, false)
        {
            eprintln!("mcp-studio: failed to unpin buffer during failed commit cleanup: {e}");
        }
        if let Some(sess) = ws.sessions.get(&(ticket_id.to_string(), path.clone()))
            && let Some(log) = ws.committed_log.get_mut(path)
            && sess.base_commit_idx < log.len()
        {
            let mut idx = sess.base_commit_idx;
            while idx < log.len() {
                if log[idx].ticket_id == ticket_id {
                    log.remove(idx);
                } else {
                    idx += 1;
                }
            }
        }
    }
    prune_orphan_committed_logs(ws);
}

pub struct VirtualEditorManager {
    journal_root: PathBuf,
    line_ending: LineEnding,
    workspaces: HashMap<String, WorkspaceVirtualState>,
}

fn validate_branch_name(branch: &str) -> Result<String, String> {
    let trimmed = branch.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("branch name must be 1..=64 characters using [a-zA-Z0-9._-]".to_string());
    }
    Ok(trimmed.to_string())
}

fn session_store_id(ticket_id: &str, rel_path: &str) -> String {
    format!("{ticket_id}__f__{}", hex::encode(rel_path.as_bytes()))
}

fn branch_store_id(ticket_id: &str, rel_path: &str, branch: &str) -> String {
    format!(
        "{ticket_id}__f__{}__br__{branch}",
        hex::encode(rel_path.as_bytes())
    )
}

/// Returns `true` when `rel_path` targets `.knowledges` or any file/subdirectory inside `.knowledges/`.
/// `.knowledges/` is strictly reserved for `knowledge.*` tools (`knowledges:read` / `knowledges:write`)
/// and must never be opened, patched, or committed via `virtual:write`.
pub fn is_knowledges_path(rel_path: &str) -> bool {
    is_knowledges_path_in(rel_path, crate::knowledges::KNOWLEDGES_DIR)
}

/// Returns `true` when `rel_path` targets `<knowledge_dir>` or any file/subdirectory inside it.
pub fn is_knowledges_path_in(rel_path: &str, knowledge_dir: &str) -> bool {
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    let prefix = format!("{kdir}/");
    let normalized = rel_path.replace('\\', "/");
    let trimmed = normalized
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/');
    if trimmed == kdir || trimmed.starts_with(&prefix) {
        return true;
    }
    if !kdir.contains('/') {
        return std::path::Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(seg) if seg == kdir.as_str()));
    }
    false
}

/// Check if deleting `rel_path` (e.g. `src/legacy/old_auth.rs`) would leave dangling
/// `mod <stem>;` or `use crate::...<stem>` references in other `.rs` files under `project_dir`
/// that are not part of `excluded_rel_paths` (files already being updated/deleted in the same ticket).
pub fn find_dangling_rust_module_refs(
    project_dir: &Path,
    rel_path: &str,
    excluded_rel_paths: &[String],
) -> Vec<String> {
    let p = Path::new(rel_path);
    if p.extension().and_then(|e| e.to_str()) != Some("rs") {
        return Vec::new();
    }
    let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if matches!(stem, "mod" | "lib" | "main" | "build") {
        return Vec::new();
    }

    let mod_decl = format!("mod {stem};");
    let pub_mod_decl = format!("pub mod {stem};");
    let crate_use = format!("crate::{stem}");
    let nested_use = format!("::{stem}::");
    let nested_use_end = format!("::{stem};");

    let mut hits = Vec::new();
    let mut stack = vec![project_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') || name_str == "target" || name_str == "node_modules" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let Ok(rel) = path.strip_prefix(project_dir) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == rel_path || excluded_rel_paths.iter().any(|x| x == &rel_str) {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (idx, line) in content.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                if code.contains(&mod_decl)
                    || code.contains(&pub_mod_decl)
                    || code.contains(&crate_use)
                    || code.contains(&nested_use)
                    || code.contains(&nested_use_end)
                {
                    hits.push(format!("{rel_str}:{}", idx + 1));
                    if hits.len() >= 10 {
                        return hits;
                    }
                }
            }
        }
    }
    hits
}

impl VirtualEditorManager {
    pub fn new(journal_root: PathBuf) -> Self {
        Self {
            journal_root,
            line_ending: LineEnding::Native,
            workspaces: HashMap::new(),
        }
    }

    pub fn set_line_ending(&mut self, mode: LineEnding) {
        self.line_ending = mode;
        for ws in self.workspaces.values_mut() {
            ws.pipeline.set_line_ending(mode);
        }
    }

    pub fn line_ending(&self) -> LineEnding {
        self.line_ending
    }

    /// Accurate physical RAM footprint for `workspace_id` (deduplicated `Arc<[u8]>` across
    /// `BufferStore` and sessions, plus `edits` and `committed_log` metadata; `D48`).
    pub fn workspace_ram_bytes(&self, workspace_id: &str) -> u64 {
        self.workspaces
            .get(workspace_id)
            .map(workspace_ram_bytes_in)
            .unwrap_or(0)
    }

    /// Backwards-compatible alias for [`Self::workspace_ram_bytes`].
    pub fn workspace_buffer_bytes(&self, workspace_id: &str) -> u64 {
        self.workspace_ram_bytes(workspace_id)
    }

    /// Total physical RAM footprint across all workspaces managed by this virtual editor.
    pub fn total_ram_bytes(&self) -> u64 {
        self.workspaces.values().map(workspace_ram_bytes_in).sum()
    }

    /// Pin or unpin a ticket's file buffer so cooperative reclaim never evicts it (`QuiesceGate` / tests).
    pub fn set_ticket_pinned(
        &mut self,
        workspace_id: &str,
        ticket_id: &str,
        rel_path: &str,
        pinned: bool,
    ) -> Result<(), String> {
        let ws = self
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "no open buffer for this workspace".to_string())?;
        let store_id = session_store_id(ticket_id, rel_path);
        ws.store
            .set_pinned(&store_id, pinned)
            .map_err(|e| format!("failed to update buffer pin state: {e}"))
    }

    /// Cooperatively reclaim idle & cold virtual buffers + orphan `committed_log` entries (`D48`).
    /// Pinned buffers (`QuiesceGate`) are never evicted; evicted buffers transparently reload
    /// from `base_trunk` + SSD delta journal on the next access.
    pub fn reclaim(
        &mut self,
        level: PressureLevel,
        target_bytes: u64,
        now_ms: i64,
        allow_shrink: bool,
    ) -> VirtualEditorReclaimStats {
        let mut stats = VirtualEditorReclaimStats::default();
        if self.workspaces.is_empty() {
            return stats;
        }
        let before_total = self.total_ram_bytes();
        let idle_timeout = Duration::from_secs(level.idle_evict_secs());

        // 1. Idle eviction & orphan committed_log pruning across all workspaces.
        for ws in self.workspaces.values_mut() {
            ws.store.tick(now_ms);
            let (evicted_idle, _) = ws.store.evict_idle_with_timeout(idle_timeout);
            stats.idle_evicted = stats.idle_evicted.saturating_add(evicted_idle.len());
            stats.committed_logs_pruned = stats
                .committed_logs_pruned
                .saturating_add(prune_orphan_committed_logs(ws));
        }

        // 2. Budget-driven LRU eviction under Contention/Critical or when above `target_bytes`.
        let after_idle_total = self.total_ram_bytes();
        if level >= PressureLevel::Contention || after_idle_total > target_bytes {
            let ws_count = self.workspaces.len().max(1) as u64;
            let per_ws_store_target = if level == PressureLevel::Critical {
                0
            } else {
                target_bytes / ws_count
            };
            for ws in self.workspaces.values_mut() {
                let (evicted_budget, _) = ws.store.enforce_ram_budget_target(per_ws_store_target);
                stats.budget_evicted = stats.budget_evicted.saturating_add(evicted_budget.len());
            }
        }

        // 3. Container shrinking (cooldown-gated by caller).
        if allow_shrink {
            for ws in self.workspaces.values_mut() {
                ws.store.shrink_containers();
                ws.committed_log.shrink_to_fit();
                ws.shared_trunks.shrink_to_fit();
                ws.sessions.shrink_to_fit();
                ws.branches.shrink_to_fit();
            }
        }

        let after_total = self.total_ram_bytes();
        stats.freed_bytes = before_total.saturating_sub(after_total);
        stats
    }

    fn ensure_workspace(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
    ) -> Result<&mut WorkspaceVirtualState, String> {
        let needs_reinit = self
            .workspaces
            .get(workspace_id)
            .is_some_and(|w| w.project_dir != project_dir);
        if needs_reinit {
            self.workspaces.remove(workspace_id);
        }
        if !self.workspaces.contains_key(workspace_id) {
            let store = BufferStore::new(&self.journal_root, workspace_id, BufferConfig::default())
                .map_err(|e| format!("failed to initialize buffer store: {e}"))?;
            let pipeline = CommitPipeline::new(project_dir, DEFAULT_HOLD_TIMEOUT_MS)
                .with_line_ending(self.line_ending);
            self.workspaces.insert(
                workspace_id.to_string(),
                WorkspaceVirtualState {
                    project_dir: project_dir.to_path_buf(),
                    store,
                    pipeline,
                    sessions: HashMap::new(),
                    branches: HashMap::new(),
                    committed_log: HashMap::new(),
                    shared_trunks: HashMap::new(),
                },
            );
        }
        self.workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| "workspace virtual editor unavailable".to_string())
    }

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
    #[allow(clippy::too_many_arguments)] // maps directly to buffer.patch tool arguments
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
                .ok()
                .flatten()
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
            let preflight_res = (|| -> Result<(), String> {
                let text = std::str::from_utf8(&stitched)
                    .map_err(|_| "file is not valid UTF-8".to_string())?;
                if !options.skip_syntax_preflight
                    && let Some(lang) = detected_lang
                {
                    syntax_preflight_in(&stitched, lang)?;
                }
                if let Some(resolver) = options.diagnostic_resolver {
                    let file_resolver = resolver.clone().with_file_path(path);
                    let diags = file_resolver
                        .check_overlay_diagnostics(text, Duration::from_millis(800))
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
                Ok(())
            })();
            if let Err(e) = preflight_res {
                purge_failed_commit_state(ws, ticket_id, &ticket_paths, now_ms);
                return Err(format!("commit failed on '{path}': preflight failed: {e}"));
            }
            prevalidated.push((path.clone(), sess, committed_since_base, stitched));
        }

        let mut committed_entries = Vec::new();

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

            let before_disk_bytes =
                std::fs::read(project_dir.join(&path)).unwrap_or_else(|_| base_trunk.to_vec());
            let before_hash = sha256_bytes(&before_disk_bytes);
            let before_content = String::from_utf8_lossy(&before_disk_bytes).into_owned();

            ws.pipeline.set_auto_format(options.auto_format);
            let commit_res = ws.pipeline.commit(
                &mut ws.store,
                &req,
                |bytes| {
                    if bytes != expected_stitched.as_slice() {
                        return Err("internal stitch parity mismatch between preview and commit"
                            .to_string());
                    }
                    Ok(())
                },
                now_ms,
            );
            ws.pipeline.set_auto_format(false);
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
                        std::fs::read(project_dir.join(&pub_path)).unwrap_or_default();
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
            let before_disk_bytes = std::fs::read(project_dir.join(del_path)).unwrap_or_default();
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

        Ok(committed_entries)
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

/// Result returned by `VirtualEditorManager::copy_asset_to_workspace` (`F42` / `T-42.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetCopyOutcome {
    pub dest_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub before_hash: Option<String>,
    pub replaced: bool,
    pub renamed: bool,
}

/// Selectively revert a previously recorded `ProvenanceEntry` on disk atomically.
pub fn revert_provenance_entry(
    project_dir: &Path,
    entry: &ProvenanceEntry,
    force: bool,
) -> Result<(String, String, &'static str), String> {
    if is_knowledges_path(&entry.path) {
        let kdir = crate::knowledges::KNOWLEDGES_DIR;
        return Err(format!("cannot revert {kdir}/ files via virtual:write"));
    }
    let rel = safe_relative(&entry.path)
        .ok_or_else(|| format!("invalid path in provenance entry: '{}'", entry.path))?;
    let abs = project_dir.join(&rel);
    let current_bytes = std::fs::read(&abs).unwrap_or_default();
    let current_hash = sha256_bytes(&current_bytes);
    if !force && current_hash != entry.after_hash {
        return Err(format!(
            "file '{}' changed since commit (expected hash {}, actual {}); pass force=true to override",
            entry.path, entry.after_hash, current_hash
        ));
    }

    let current_str = String::from_utf8_lossy(&current_bytes).into_owned();
    let empty_hash = sha256_bytes(&[]);
    if entry.before_content.is_empty() && entry.before_hash == empty_hash {
        if abs.exists() {
            std::fs::remove_file(&abs)
                .map_err(|e| format!("failed removing reverted file '{}': {e}", entry.path))?;
        }
        let diff = build_unified_diff(&entry.path, &current_str, "", 3);
        Ok((empty_hash, diff.unified_diff, "deleted"))
    } else {
        publish_atomic(project_dir, &entry.path, entry.before_content.as_bytes())
            .map_err(|e| format!("failed restoring '{}': {e}", entry.path))?;
        let new_hash = sha256_bytes(entry.before_content.as_bytes());
        let diff = build_unified_diff(&entry.path, &current_str, &entry.before_content, 3);
        Ok((new_hash, diff.unified_diff, "restored"))
    }
}

/// AUD-17: Allow `buffer.patch` on a symbol-scoped ticket when:
/// 1. The file is not a tree-sitter supported AST language (fallback to patch),
/// 2. The patch byte range lies strictly before the first AST symbol (imports/preamble), or
/// 3. The patch byte range lies inside one of the ticket's declared target symbols.
fn is_patch_allowed_for_symbol_scoped_targets(
    rel_path: &str,
    source: &str,
    start: usize,
    end: usize,
    targets: &[FileTarget],
) -> bool {
    let Some(lang) = AstLanguage::from_path(rel_path) else {
        return true;
    };
    let Ok((symbols, _)) = extract_file_index(source, lang) else {
        return true;
    };
    if symbols.is_empty() {
        return true;
    }
    let first_sym_start = symbols
        .iter()
        .map(|(s, _)| s.range.start_byte)
        .min()
        .unwrap_or(usize::MAX);
    // Allow patching top-of-file imports/preamble before the first symbol.
    if end <= first_sym_start {
        return true;
    }
    let allowed_names: Vec<&str> = targets.iter().filter_map(|t| t.symbol.as_deref()).collect();
    symbols.iter().any(|(sym, _)| {
        allowed_names.contains(&sym.name.as_str())
            && start >= sym.range.start_byte
            && end <= sym.range.end_byte
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "mcp-studio-ve-t35-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj = base.join("proj");
        let journal = base.join("journals");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(&journal).unwrap();
        (base, proj)
    }

    fn update_target(path: &str) -> Vec<FileTarget> {
        vec![FileTarget {
            path: path.to_string(),
            op: FileOp::Update,
            symbol: None,
        }]
    }

    #[test]
    fn shared_arc_base_trunk_deduplicates_ram_across_concurrent_tickets() {
        let (base, proj) = temp_workspace("arc-dedup");
        let content = "a".repeat(4096);
        std::fs::write(proj.join("src/big.txt"), &content).unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let targets = update_target("src/big.txt");

        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/big.txt",
            &targets,
            None,
            1_000,
        )
        .unwrap();
        let ram_one = mgr.workspace_ram_bytes("ws1");
        assert_eq!(
            ram_one, 4096,
            "single unpatched session must share one 4KiB Arc<[u8]> with BufferStore"
        );

        mgr.open_buffer(
            "ws1",
            &proj,
            "t2",
            "agent-b",
            "src/big.txt",
            &targets,
            None,
            2_000,
        )
        .unwrap();
        let ram_two = mgr.workspace_ram_bytes("ws1");
        assert_eq!(
            ram_two, 4096,
            "second ticket opening identical file version must share the exact same Arc<[u8]> without 2x RAM"
        );

        let ws = mgr.workspaces.get("ws1").unwrap();
        let s1 = ws
            .sessions
            .get(&("t1".into(), "src/big.txt".into()))
            .unwrap();
        let s2 = ws
            .sessions
            .get(&("t2".into(), "src/big.txt".into()))
            .unwrap();
        assert!(Arc::ptr_eq(&s1.base_trunk, &s2.base_trunk));

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn reclaim_evicts_cold_buffers_preserves_pinned_and_reloads_deltas_transparently() {
        let (base, proj) = temp_workspace("reclaim-reload");
        std::fs::write(proj.join("src/a.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
        std::fs::write(
            proj.join("src/b.rs"),
            "pub fn beta() -> i32 { 200 }\npub fn gamma() -> i32 { 300 }\n",
        )
        .unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let t_a = update_target("src/a.rs");
        let t_b = update_target("src/b.rs");

        mgr.open_buffer("ws1", &proj, "t1", "agent-a", "src/a.rs", &t_a, None, 1_000)
            .unwrap();
        mgr.open_buffer("ws1", &proj, "t2", "agent-b", "src/b.rs", &t_b, None, 2_000)
            .unwrap();

        // Patch both tickets so both have live delta ops in their SSD journals.
        mgr.patch_buffer_snippet(
            "ws1", "t1", None, "src/a.rs", "alpha", "{ 1 }", "{ 111 }", None, 3_000,
        )
        .unwrap();
        mgr.patch_buffer_snippet(
            "ws1", "t2", None, "src/b.rs", "beta", "{ 200 }", "{ 222 }", None, 4_000,
        )
        .unwrap();

        // Pin t1 (simulating QuiesceGate) and trigger Critical reclaim.
        mgr.set_ticket_pinned("ws1", "t1", "src/a.rs", true)
            .unwrap();
        let stats = mgr.reclaim(PressureLevel::Critical, 0, 100_000, true);
        assert!(
            stats.idle_evicted + stats.budget_evicted >= 1,
            "cold non-pinned buffer t2 must be evicted: {stats:?}"
        );

        {
            let ws = mgr.workspaces.get("ws1").unwrap();
            let id1 = session_store_id("t1", "src/a.rs");
            let id2 = session_store_id("t2", "src/b.rs");
            assert!(
                ws.store.is_materialized(&id1, "src/a.rs"),
                "pinned buffer t1 must remain materialized"
            );
            assert!(
                !ws.store.is_materialized(&id2, "src/b.rs"),
                "unpinned cold buffer t2 must be evicted to SSD journal"
            );
        }

        // Accessing evicted t2 transparently reloads from base_trunk + journal with delta intact!
        let preview = mgr.preview_buffer("ws1", "t2", None, "src/b.rs").unwrap();
        assert_eq!(
            preview,
            "pub fn beta() -> i32 { 222 }\npub fn gamma() -> i32 { 300 }\n"
        );

        // Follow-up non-overlapping patch & commit on the reloaded buffer must preserve both deltas.
        mgr.patch_buffer_snippet(
            "ws1", "t2", None, "src/b.rs", "gamma", "{ 300 }", "{ 333 }", None, 101_000,
        )
        .unwrap();
        let committed = mgr
            .commit_ticket("ws1", &proj, "t2", &t_b, CommitOptions::default(), 102_000)
            .unwrap();
        assert_eq!(committed.len(), 1);
        assert_eq!(
            std::fs::read_to_string(proj.join("src/b.rs")).unwrap(),
            "pub fn beta() -> i32 { 222 }\npub fn gamma() -> i32 { 333 }\n"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn orphan_committed_log_pruned_when_last_session_for_path_finishes() {
        let (base, proj) = temp_workspace("prune-log");
        std::fs::write(
            proj.join("src/lib.rs"),
            "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\n",
        )
        .unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let targets = update_target("src/lib.rs");

        // Open two concurrent sessions on the same file.
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/lib.rs",
            &targets,
            None,
            1_000,
        )
        .unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            "t2",
            "agent-b",
            "src/lib.rs",
            &targets,
            None,
            1_100,
        )
        .unwrap();

        mgr.patch_buffer_snippet(
            "ws1",
            "t1",
            None,
            "src/lib.rs",
            "one",
            "{ 1 }",
            "{ 10 }",
            None,
            2_000,
        )
        .unwrap();
        mgr.commit_ticket(
            "ws1",
            &proj,
            "t1",
            &targets,
            CommitOptions::default(),
            3_000,
        )
        .unwrap();

        // While t2 is still open on src/lib.rs, committed_log MUST be retained for rebasing.
        assert!(
            mgr.workspaces
                .get("ws1")
                .unwrap()
                .committed_log
                .contains_key("src/lib.rs")
        );

        // Once t2 finishes (discard or commit), orphan committed_log entry is automatically pruned.
        mgr.discard_buffer("ws1", "t2").unwrap();
        assert!(
            !mgr.workspaces
                .get("ws1")
                .unwrap()
                .committed_log
                .contains_key("src/lib.rs"),
            "orphan committed_log must be pruned when no active sessions reference the path"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn i2_a1_three_sequential_patches_preview_equals_committed_disk_bytes() {
        let (base, proj) = temp_workspace("i2-a1-multi-patch");
        let orig = concat!(
            "package main\n\n",
            "func first() int { return 1 }\n",
            "func second() int { return 2 }\n",
            "func third() int { return 3 }\n",
        );
        std::fs::write(proj.join("src/main.go"), orig).unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let targets = update_target("src/main.go");
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/main.go",
            &targets,
            None,
            1_000,
        )
        .unwrap();

        // Three consecutive length-changing patches (each shifts downstream byte offsets).
        mgr.patch_buffer_snippet(
            "ws1",
            "t1",
            None,
            "src/main.go",
            "",
            "return 1",
            "return 100001",
            None,
            1_100,
        )
        .unwrap();
        mgr.patch_buffer_snippet(
            "ws1",
            "t1",
            None,
            "src/main.go",
            "",
            "return 2",
            "return 200002",
            None,
            1_200,
        )
        .unwrap();
        mgr.patch_buffer_snippet(
            "ws1",
            "t1",
            None,
            "src/main.go",
            "",
            "return 3",
            "return 300003",
            None,
            1_300,
        )
        .unwrap();

        let preview = mgr
            .preview_buffer("ws1", "t1", None, "src/main.go")
            .unwrap();
        let committed = mgr
            .commit_ticket(
                "ws1",
                &proj,
                "t1",
                &targets,
                CommitOptions::default(),
                1_400,
            )
            .unwrap();
        assert_eq!(committed.len(), 1);
        let disk = std::fs::read_to_string(proj.join("src/main.go")).unwrap();
        assert_eq!(
            preview, disk,
            "buffer.preview must be 100% byte-identical to disk after buffer.commit"
        );
        assert!(disk.contains("return 100001"));
        assert!(disk.contains("return 200002"));
        assert!(disk.contains("return 300003"));

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn i2_a2_zero_range_prepend_guard_and_whole_file_replace_mode() {
        let (base, proj) = temp_workspace("i2-a2-replace-guard");
        let orig = "pub fn old() -> i32 { 1 }\n";
        std::fs::write(proj.join("src/lib.rs"), orig).unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let targets = update_target("src/lib.rs");
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/lib.rs",
            &targets,
            None,
            1_000,
        )
        .unwrap();

        // Guard rejects start=0, end=0 on non-empty update buffer without allow_prepend=true.
        let err = mgr
            .patch_buffer(
                "ws1",
                "t1",
                None,
                "src/lib.rs",
                "",
                0,
                0,
                "pub fn replaced() -> i32 { 2 }\n",
                None,
                false,
                1_100,
            )
            .unwrap_err();
        assert!(err.contains("refusing to prepend"), "err={err}");
        assert_eq!(
            mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap(),
            orig,
            "rejected prepend must leave buffer untouched"
        );

        // Explicit whole-file replace replaces the entire file cleanly without prepending.
        let new_file = "pub fn replaced() -> i32 { 2 }\n";
        mgr.replace_buffer("ws1", "t1", None, "src/lib.rs", new_file, None, 1_200)
            .unwrap();
        let preview = mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap();
        assert_eq!(preview, new_file);

        // Explicit allow_prepend=true still permits intentional header insertion at byte 0.
        mgr.patch_buffer(
            "ws1",
            "t1",
            None,
            "src/lib.rs",
            "",
            0,
            0,
            "// header\n",
            None,
            true,
            1_300,
        )
        .unwrap();
        let preview_with_header = mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap();
        assert_eq!(
            preview_with_header,
            "// header\npub fn replaced() -> i32 { 2 }\n"
        );

        mgr.commit_ticket(
            "ws1",
            &proj,
            "t1",
            &targets,
            CommitOptions::default(),
            1_400,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(proj.join("src/lib.rs")).unwrap(),
            preview_with_header
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn i2_a3_preflight_fail_discard_reopen_repatch_commit_has_no_stale_conflict() {
        let (base, proj) = temp_workspace("i2-a3-stale-purge");
        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let create_targets = vec![
            FileTarget {
                path: "src/good.rs".to_string(),
                op: FileOp::Create,
                symbol: None,
            },
            FileTarget {
                path: "src/bad.rs".to_string(),
                op: FileOp::Create,
                symbol: None,
            },
        ];

        // Open two new files (both use unit `__file__`); one valid, one broken syntax.
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/good.rs",
            &[create_targets[0].clone()],
            Some(true),
            1_000,
        )
        .unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/bad.rs",
            &[create_targets[1].clone()],
            Some(true),
            1_000,
        )
        .unwrap();

        mgr.replace_buffer(
            "ws1",
            "t1",
            None,
            "src/good.rs",
            "pub fn ok() -> i32 { 1 }\n",
            None,
            1_100,
        )
        .unwrap();
        mgr.replace_buffer(
            "ws1",
            "t1",
            None,
            "src/bad.rs",
            "pub fn broken( -> {\n",
            None,
            1_100,
        )
        .unwrap();

        // Commit fails preflight on src/bad.rs -> MUST NOT write src/good.rs or leave stale `__file__` units.
        let fail_err = mgr
            .commit_ticket(
                "ws1",
                &proj,
                "t1",
                &create_targets,
                CommitOptions::default(),
                1_200,
            )
            .unwrap_err();
        assert!(fail_err.contains("preflight failed"), "err={fail_err}");
        assert!(
            !proj.join("src/good.rs").exists(),
            "two-phase preflight failure must leave disk untouched"
        );

        // Discard -> reopen -> re-patch -> commit must succeed without `first-committer-wins`.
        mgr.discard_buffer("ws1", "t1").unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/good.rs",
            &[create_targets[0].clone()],
            Some(true),
            1_300,
        )
        .unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            "t1",
            "agent-a",
            "src/bad.rs",
            &[create_targets[1].clone()],
            Some(true),
            1_300,
        )
        .unwrap();
        mgr.replace_buffer(
            "ws1",
            "t1",
            None,
            "src/good.rs",
            "pub fn ok() -> i32 { 1 }\n",
            None,
            1_400,
        )
        .unwrap();
        mgr.replace_buffer(
            "ws1",
            "t1",
            None,
            "src/bad.rs",
            "pub fn fixed() -> i32 { 2 }\n",
            None,
            1_400,
        )
        .unwrap();

        let committed = mgr
            .commit_ticket(
                "ws1",
                &proj,
                "t1",
                &create_targets,
                CommitOptions::default(),
                1_500,
            )
            .unwrap();
        assert_eq!(committed.len(), 2);
        assert_eq!(
            std::fs::read_to_string(proj.join("src/good.rs")).unwrap(),
            "pub fn ok() -> i32 { 1 }\n"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("src/bad.rs")).unwrap(),
            "pub fn fixed() -> i32 { 2 }\n"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn f42_copy_asset_to_workspace_enforces_boundaries_extensions_and_locks() {
        use mcp_studio_core::editor::commit::CopyConflictPolicy;
        use mcp_studio_core::editor::gate::Begin;

        let (base, proj) = temp_workspace("f42-asset-copy");
        let assets_img_dir = proj.join(".specs/raw-assets/images");
        let assets_raw_dir = proj.join(".specs/raw-assets/raws");
        std::fs::create_dir_all(&assets_img_dir).unwrap();
        std::fs::create_dir_all(&assets_raw_dir).unwrap();
        std::fs::create_dir_all(proj.join(".git")).unwrap();

        let png_bytes: Vec<u8> = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00, 0xEE, 0x11,
        ]
        .to_vec();
        let src_png = assets_img_dir.join("logo.png");
        std::fs::write(&src_png, &png_bytes).unwrap();

        let src_md = assets_raw_dir.join("guide.md");
        std::fs::write(
            &src_md, "# Guide
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/guide.md"),
            "# Existing
",
        )
        .unwrap();

        let mut mgr = VirtualEditorManager::new(base.join("journals"));
        let ignored = vec!["generated/".to_string()];

        // 1. Custom knowledge_dir (`.specs/`) rejected via `is_knowledges_path_in`.
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                ".specs/logo.png",
                CopyConflictPolicy::Reject,
                1_000,
            )
            .unwrap_err();
        assert!(err.contains(".specs/"), "expected .specs/ rejection: {err}");

        // 2. Forbidden directory rejected.
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                ".git/logo.png",
                CopyConflictPolicy::Reject,
                1_000,
            )
            .unwrap_err();
        assert!(err.contains("forbidden"), "{err}");

        // 3. ignored_paths rejected.
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                "generated/logo.png",
                CopyConflictPolicy::Reject,
                1_000,
            )
            .unwrap_err();
        assert!(err.contains("ignored_paths"), "{err}");

        // 4. Extension mismatch rejected (both different ext and missing ext).
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                "public/logo.js",
                CopyConflictPolicy::Reject,
                1_000,
            )
            .unwrap_err();
        assert!(err.contains("extension_mismatch"), "{err}");

        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                "public/logo",
                CopyConflictPolicy::Reject,
                1_000,
            )
            .unwrap_err();
        assert!(err.contains("extension_mismatch"), "{err}");

        // 5. File opened in virtual buffer by another ticket rejected.
        let targets = update_target("src/guide.md");
        mgr.open_buffer(
            "ws1",
            &proj,
            "t_other",
            "agent-other",
            "src/guide.md",
            &targets,
            None,
            1_100,
        )
        .unwrap();
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_md,
                "guide.md",
                "src/guide.md",
                CopyConflictPolicy::Overwrite,
                1_200,
            )
            .unwrap_err();
        assert!(err.contains("opened in a virtual buffer"), "{err}");

        // 6. Destination held by QuiesceGate rejected.
        {
            let ws = mgr.ensure_workspace("ws1", &proj).unwrap();
            assert!(matches!(
                ws.pipeline
                    .gate_mut()
                    .begin("public/held.png", "t_other", 1_250),
                Begin::Acquired { .. }
            ));
        }
        let err = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                "public/held.png",
                CopyConflictPolicy::Reject,
                1_300,
            )
            .unwrap_err();
        assert!(err.contains("held"), "{err}");
        {
            let ws = mgr.ensure_workspace("ws1", &proj).unwrap();
            let _ = ws
                .pipeline
                .gate_mut()
                .finish("public/held.png", "t_other", 1_310);
        }

        // 7. Valid binary copy succeeds and leaves source untouched.
        let copied = mgr
            .copy_asset_to_workspace(
                "ws1",
                &proj,
                ".specs",
                &ignored,
                "t1",
                &src_png,
                "logo.png",
                "public/logo.png",
                CopyConflictPolicy::Reject,
                1_400,
            )
            .unwrap();
        assert_eq!(copied.dest_path, "public/logo.png");
        assert_eq!(copied.bytes, png_bytes.len() as u64);
        assert!(!copied.replaced);
        assert!(!copied.renamed);
        assert_eq!(
            std::fs::read(proj.join("public/logo.png")).unwrap(),
            png_bytes
        );
        assert_eq!(std::fs::read(&src_png).unwrap(), png_bytes);

        std::fs::remove_dir_all(&base).ok();
    }
}
