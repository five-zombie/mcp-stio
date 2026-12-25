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

mod buffer_ops;
mod commit;
mod contract_guard;
mod edit_ops;
mod helpers;
mod parity_guard;
mod refactor_guard;
mod srp_cache;
mod types;

#[cfg(test)]
mod tests;
#[cfg(test)]
use mcp_studio_core::editor::diff::sha256_bytes;
#[cfg(test)]
use mcp_studio_core::tickets::{FileOp, FileTarget};
#[cfg(test)]
use mcp_studio_storage::edit_provenance::ProvenanceEntry;
#[cfg(test)]
use std::sync::Arc;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mcp_studio_core::editor::buffer::{BufferConfig, BufferStore};
use mcp_studio_core::editor::commit::{CommitPipeline, LineEnding};
use mcp_studio_core::resources::PressureLevel;

use self::helpers::*;
pub use self::helpers::{
    find_dangling_rust_module_refs, is_knowledges_path, is_knowledges_path_in,
    revert_provenance_entry,
};
pub use self::srp_cache::{
    CachedFileSrp, CachedSrpSymbol, DEFAULT_SRP_CACHE_MAX_BYTES, DEFAULT_SRP_CACHE_MAX_ENTRIES,
    SrpCommitGateInput, SrpEvaluationReport, SrpFingerprintCache, SrpNewHelperCandidate,
    SrpPathFinding, SrpReusePeer, StagedSrpBuffer, evaluate_buffers_srp, load_peer_fingerprints,
};
pub(super) use self::types::*;
pub use self::types::{
    AssetCopyOutcome, CommitOptions, CommitParityAuditSummary, CommitParityGateInput,
    CommitTicketOutput, CommittedFileEntry, PatchBufferOutput, RequiredPublicSymbol, SymbolOp,
    TicketBufferInspection, VirtualEditorReclaimStats, VirtualSessionInfo,
};

pub struct VirtualEditorManager {
    journal_root: PathBuf,
    line_ending: LineEnding,
    workspaces: HashMap<String, WorkspaceVirtualState>,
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
        // Canonicalize so symlink aliases (e.g. macOS `/var` vs `/private/var`)
        // never trigger a spurious reinit that wipes active sessions and locks (`AUD-CI-02`).
        let canon_project = match std::fs::canonicalize(project_dir) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => project_dir.to_path_buf(),
            Err(e) => return Err(format!("project_dir is not accessible: {e}")),
        };
        let needs_reinit = self
            .workspaces
            .get(workspace_id)
            .is_some_and(|w| w.project_dir != canon_project);
        if needs_reinit {
            self.workspaces.remove(workspace_id);
        }
        if !self.workspaces.contains_key(workspace_id) {
            let store = BufferStore::new(&self.journal_root, workspace_id, BufferConfig::default())
                .map_err(|e| format!("failed to initialize buffer store: {e}"))?;
            let pipeline = CommitPipeline::new(&canon_project, DEFAULT_HOLD_TIMEOUT_MS)
                .with_line_ending(self.line_ending);
            self.workspaces.insert(
                workspace_id.to_string(),
                WorkspaceVirtualState {
                    project_dir: canon_project,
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
}
