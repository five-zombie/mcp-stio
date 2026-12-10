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
use mcp_studio_core::editor::stitcher::BlockEdit;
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
            (ticket_id.to_string(), rel_path.to_string()),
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
    /// Enforces `FileTarget` bounds: rejects whole-file delete targets and symbol-scoped targets.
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

        ws.store
            .patch(&store_id, rel_path, start, end, replacement)
            .map_err(|e| format!("buffer patch failed: {e}"))?;

        let after_bytes = ws
            .store
            .preview(&store_id, rel_path)
            .map_err(|e| format!("buffer read failed: {e}"))?;
        let after_str = String::from_utf8_lossy(&after_bytes).into_owned();
        let diff = build_unified_diff(rel_path, &before_str, &after_str, 3);

        let block_key = if !unit.is_empty() {
            unit.to_string()
        } else if sess.is_new_file {
            "__file__".to_string()
        } else {
            format!("range:{start}:{end}")
        };
        let patch_bytes = replacement.len();
        let target_bytes = sess.base_trunk.len();
        sess.edits.push(BlockEdit {
            ticket_id: ticket_id.to_string(),
            block: block_key,
            start,
            end,
            replacement: replacement.to_string(),
        });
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
                ws.store
                    .patch(&store_id, rel_path, start_byte, end_byte, replacement)
                    .map_err(|e| format!("buffer patch failed: {e}"))?;
                let block_key = if !unit.is_empty() {
                    unit.to_string()
                } else if sess.is_new_file {
                    "__file__".to_string()
                } else {
                    format!("range:{start_byte}:{end_byte}")
                };
                let patch_bytes = replacement.len();
                let target_bytes = sess.base_trunk.len();
                sess.edits.push(BlockEdit {
                    ticket_id: ticket_id.to_string(),
                    block: block_key,
                    start: start_byte,
                    end: end_byte,
                    replacement: replacement.to_string(),
                });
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

        let trunk_str = std::str::from_utf8(&sess.base_trunk)
            .map_err(|_| "file is not valid UTF-8 for AST symbol editing".to_string())?;
        let lang = AstLanguage::from_path(rel_path).unwrap_or(AstLanguage::Rust);

        let planned: Vec<BlockEdit> = match op {
            SymbolOp::Replace {
                symbol,
                new_content,
            } => vec![
                plan_replace_in(trunk_str, &symbol, &new_content, ticket_id, lang)
                    .map_err(|e| e.to_string())?,
            ],
            SymbolOp::Insert {
                symbol,
                position,
                text,
            } => vec![
                plan_insert_in(trunk_str, &symbol, position, &text, ticket_id, lang)
                    .map_err(|e| e.to_string())?,
            ],
            SymbolOp::Rename { old_name, new_name } => {
                plan_rename_in(trunk_str, &old_name, &new_name, ticket_id, lang)
                    .map_err(|e| e.to_string())?
            }
            SymbolOp::Delete { symbol, force } => {
                vec![
                    plan_delete_in(trunk_str, &symbol, force, ticket_id, lang)
                        .map_err(|e| e.to_string())?,
                ]
            }
        };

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
        let before_str = String::from_utf8_lossy(&before_bytes).into_owned();
        let mut sorted = planned.clone();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.start));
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
        sess.edits.extend(planned);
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
        let mut sorted = planned.clone();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.start));
        let mut patch_bytes = 0usize;
        for e in &sorted {
            patch_bytes = patch_bytes.saturating_add(e.replacement.len());
            ws.store
                .patch(&store_id, rel_path, e.start, e.end, &e.replacement)
                .map_err(|err| format!("buffer patch failed: {err}"))?;
        }
        let target_bytes = sess.base_trunk.len();
        sess.edits.extend(planned);
        Ok((matches, sess.edits.len(), patch_bytes, target_bytes))
    }

    /// Materialize current buffer (or CoW branch) contents without touching disk.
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
        let (store_id, base_trunk) = match &branch_name {
            Some(b) => {
                let Some(sess) =
                    ws.branches
                        .get(&(ticket_id.to_string(), rel_path.to_string(), b.clone()))
                else {
                    return Err(format!(
                        "branch '{b}' not found for ticket '{ticket_id}' on '{rel_path}'"
                    ));
                };
                (
                    branch_store_id(ticket_id, rel_path, b),
                    Some(Arc::clone(&sess.base_trunk)),
                )
            }
            None => {
                let base_opt = if let Some(sess) = ws
                    .sessions
                    .get(&(ticket_id.to_string(), rel_path.to_string()))
                {
                    if sess.staged_delete {
                        return Err(format!(
                            "file '{rel_path}' is staged for atomic deletion (op: 'delete')"
                        ));
                    }
                    Some(Arc::clone(&sess.base_trunk))
                } else {
                    None
                };
                (session_store_id(ticket_id, rel_path), base_opt)
            }
        };
        if let Some(ref base) = base_trunk {
            ensure_materialized_in(&mut ws.store, &ws.project_dir, &store_id, rel_path, base)?;
        }
        let bytes = ws
            .store
            .preview(&store_id, rel_path)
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

    /// Discard all open file buffers, CoW branches & journals for `ticket_id`.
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
                ws.store
                    .discard(&session_store_id(ticket_id, p))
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
            prune_orphan_committed_logs(ws);
        }
        Ok(())
    }

    /// Commit all active file buffers (and any manifest whole-file `delete` targets) for `ticket_id`
    /// via `CommitPipeline` (`QuiesceGate` + preflight + optional LSP overlay + formatter + atomic publish).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_ticket(
        &mut self,
        workspace_id: &str,
        project_dir: &Path,
        ticket_id: &str,
        manifest: &[FileTarget],
        auto_format: bool,
        diagnostic_resolver: Option<&CompositeSymbolSource>,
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

        let mut committed_entries = Vec::new();

        // 1. Execute non-delete open sessions (create / update).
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
            let base_trunk = sess.base_trunk.clone();
            let edits = sess.edits.clone();
            let committed_since_base: Vec<BlockEdit> = ws
                .committed_log
                .get(path)
                .map(|log| log.get(sess.base_commit_idx..).unwrap_or(&[]).to_vec())
                .unwrap_or_default();

            let store_id = session_store_id(ticket_id, path);
            let detected_lang = AstLanguage::from_path(path);
            let req = CommitRequest {
                ticket_id: &store_id,
                path,
                base_trunk: &base_trunk,
                edits: edits.clone(),
                committed_since_base,
            };

            let before_disk_bytes =
                std::fs::read(project_dir.join(path)).unwrap_or_else(|_| base_trunk.to_vec());
            let before_hash = sha256_bytes(&before_disk_bytes);
            let before_content = String::from_utf8_lossy(&before_disk_bytes).into_owned();

            ws.pipeline.set_auto_format(auto_format);
            let commit_res = ws.pipeline.commit(
                &mut ws.store,
                &req,
                |bytes| {
                    let text = std::str::from_utf8(bytes)
                        .map_err(|_| "file is not valid UTF-8".to_string())?;
                    if let Some(lang) = detected_lang {
                        syntax_preflight_in(bytes, lang)?;
                    }
                    if let Some(resolver) = diagnostic_resolver {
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
                },
                now_ms,
            );
            ws.pipeline.set_auto_format(false);
            let outcome = commit_res.map_err(|e| format!("commit failed on '{path}': {e}"))?;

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
            .commit_ticket("ws1", &proj, "t2", &t_b, false, None, 102_000)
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
        mgr.commit_ticket("ws1", &proj, "t1", &targets, false, None, 3_000)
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
}
