//! Materialization, RAM accounting, stitching, path validation, and provenance helpers.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Weak};

use mcp_studio_ast_engine::{AstLanguage, extract_file_index};
use mcp_studio_core::editor::buffer::{BufferStore, DirTrunk, safe_relative};
use mcp_studio_core::editor::commit::publish_atomic;
use mcp_studio_core::editor::diff::{build_unified_diff, sha256_bytes};
use mcp_studio_core::editor::stitcher::{BlockEdit, stitch_buffer};
use mcp_studio_core::tickets::FileTarget;
use mcp_studio_storage::edit_provenance::ProvenanceEntry;

use super::types::{SessionTrunk, TicketBufferSession, WorkspaceVirtualState};

pub(super) fn ensure_materialized_in(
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

pub(super) fn intern_shared_trunk(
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

pub(super) fn estimate_edits_bytes(edits: &[BlockEdit]) -> u64 {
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

pub(super) fn workspace_ram_bytes_in(ws: &WorkspaceVirtualState) -> u64 {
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

pub(super) fn prune_orphan_committed_logs(ws: &mut WorkspaceVirtualState) -> usize {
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
pub(super) fn stitch_session_bytes(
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
pub(super) fn purge_failed_commit_state(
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

pub(super) fn validate_branch_name(branch: &str) -> Result<String, String> {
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

pub(super) fn session_store_id(ticket_id: &str, rel_path: &str) -> String {
    format!("{ticket_id}__f__{}", hex::encode(rel_path.as_bytes()))
}

pub(super) fn branch_store_id(ticket_id: &str, rel_path: &str, branch: &str) -> String {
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

/// Read file bytes, returning empty bytes only when the path is absent (`NotFound`).
/// Propagates all other I/O errors so provenance hashes and diffs are never corrupted silently.
pub(super) fn read_bytes_or_empty_if_not_found(abs: &Path, label: &str) -> Result<Vec<u8>, String> {
    match std::fs::read(abs) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("failed reading '{label}': {e}")),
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
    let current_bytes = read_bytes_or_empty_if_not_found(&abs, &entry.path)?;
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
pub(super) fn is_patch_allowed_for_symbol_scoped_targets(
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
