//! Public and internal data types for the Virtual Editor runtime.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Weak};

use mcp_studio_ast_engine::CompositeSymbolSource;
use mcp_studio_core::commit_parity::{ParityExplanation, SplitMapping, SymbolCallerRef};
use mcp_studio_core::editor::buffer::{BufferStore, DirTrunk, TrunkSource};
use mcp_studio_core::editor::commit::CommitPipeline;
use mcp_studio_core::editor::diff::CompactDiff;
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::editor::symbol::InsertPosition;
use mcp_studio_core::tickets::{FileOp, FileTarget};

pub(super) const DEFAULT_HOLD_TIMEOUT_MS: i64 = 5_000;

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

/// Public contract symbol referenced by an active parallel ticket that must remain available
/// at commit time (`AUD-D40-09` / `T-D40.9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredPublicSymbol {
    pub owner_ticket_id: String,
    pub symbol: String,
    pub public_hash: String,
    pub origin_paths: Vec<String>,
}

/// Pre-loaded Commit Parity Gate inputs prepared outside `VirtualEditorManager` lock (`T-44.3`, `T-44.5`).
pub struct CommitParityGateInput<'a> {
    pub split_mappings: &'a [SplitMapping],
    pub explanations: &'a [ParityExplanation],
    pub external_callers: &'a BTreeMap<String, Vec<SymbolCallerRef>>,
    /// One-time human approval bound to a single `bundle_sha256` (`T-44.5`).
    pub approved_bundle_sha256: Option<&'a str>,
}

/// Summary of Phase-1 Commit Parity Gate execution returned on successful publish (`T-44.3`, `T-44.5`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitParityAuditSummary {
    pub bundle_sha256: String,
    pub auto_approved: bool,
    pub human_approved: bool,
    pub verified_notes: Vec<String>,
    pub split_matches_count: usize,
}

/// Full output returned by [`super::VirtualEditorManager::commit_ticket_detailed_with_gates`].
#[derive(Debug, Clone)]
pub struct CommitTicketOutput {
    pub entries: Vec<CommittedFileEntry>,
    pub format_backend: Option<&'static str>,
    pub srp_report: super::srp_cache::SrpEvaluationReport,
    pub parity_summary: CommitParityAuditSummary,
}

/// Execution flags for [`VirtualEditorManager::commit_ticket`] (`I2-B.2`, `T-SH.15`, `T-43.5`, `T-44.3`).
#[derive(Default)]
pub struct CommitOptions<'a> {
    pub auto_format: bool,
    pub format_lsp_allowed: bool,
    pub format_lsp_strict: bool,
    pub skip_syntax_preflight: bool,
    pub strict_behavior_preserving_refactor: bool,
    pub diagnostic_resolver: Option<&'a CompositeSymbolSource>,
    pub required_public_symbols: &'a [RequiredPublicSymbol],
    pub srp_gate: Option<&'a super::srp_cache::SrpCommitGateInput<'a>>,
    pub parity_gate: Option<&'a CommitParityGateInput<'a>>,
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
pub(super) struct TicketBufferSession {
    pub(super) targets: Vec<FileTarget>,
    pub(super) base_trunk: Arc<[u8]>,
    pub(super) base_commit_idx: usize,
    pub(super) edits: Vec<BlockEdit>,
    pub(super) is_new_file: bool,
    pub(super) staged_delete: bool,
    pub(super) frozen: bool,
}

impl TicketBufferSession {
    pub(super) fn has_whole_file_write(&self) -> bool {
        self.targets
            .iter()
            .any(|t| matches!(t.op, FileOp::Create | FileOp::Update) && t.symbol.is_none())
    }

    pub(super) fn allowed_update_symbols(&self) -> Vec<&str> {
        self.targets
            .iter()
            .filter(|t| t.op == FileOp::Update)
            .filter_map(|t| t.symbol.as_deref())
            .collect()
    }

    pub(super) fn allowed_delete_symbols(&self) -> Vec<&str> {
        self.targets
            .iter()
            .filter(|t| t.op == FileOp::Delete)
            .filter_map(|t| t.symbol.as_deref())
            .collect()
    }
}

pub(super) struct WorkspaceVirtualState {
    pub(super) project_dir: PathBuf,
    pub(super) store: BufferStore,
    pub(super) pipeline: CommitPipeline,
    /// Multi-file virtual sessions keyed by `(ticket_id, rel_path)` (`T-11.4`).
    pub(super) sessions: HashMap<(String, String), TicketBufferSession>,
    /// Copy-on-Write virtual branches keyed by `(ticket_id, rel_path, branch_name)`.
    pub(super) branches: HashMap<(String, String, String), TicketBufferSession>,
    /// Chronological edits committed per relative path (for multi-agent rebasing).
    pub(super) committed_log: HashMap<String, Vec<BlockEdit>>,
    /// Deduplicated immutable base trunks keyed by `(rel_path, sha256_hex)` so multiple
    /// concurrent tickets opening the same file version share one `Arc<[u8]>` allocation (`D48`).
    pub(super) shared_trunks: HashMap<(String, String), Weak<[u8]>>,
}

/// Trunk source used for transparent reload of an evicted buffer from its session's exact
/// `base_trunk` + SSD delta journal (immune to later commits on disk by other tickets).
pub(super) struct SessionTrunk<'a> {
    pub(super) rel_path: &'a str,
    pub(super) base_trunk: &'a [u8],
    pub(super) fallback: DirTrunk,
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
