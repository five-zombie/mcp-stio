//! Strict AST verification for auto-escalated behavior-preserving `refactor` splits
//! (`AUD-D40-03`, `FR-18.10`), reusing pre-extracted [`FileParitySurface`] instances (`T-44.3`).

use std::collections::{BTreeMap, BTreeSet};

use mcp_studio_ast_engine::{AstLanguage, FileParitySurface, extract_file_parity_surface};
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::tickets::{FileOp, FileTarget};

use super::types::TicketBufferSession;

struct RefactorSurfaces {
    before_source_names: BTreeSet<String>,
    after_source_names: BTreeSet<String>,
    after_created_names: BTreeSet<String>,
    before_pub: BTreeMap<(String, String), usize>,
    after_pub: BTreeMap<(String, String), usize>,
}

fn partition_refactor_manifest(
    manifest: &[FileTarget],
    whole_file_deletes: &[String],
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    if !whole_file_deletes.is_empty() || manifest.iter().any(|t| t.op == FileOp::Delete) {
        return Err("auto-escalated refactor split forbids op 'delete'".into());
    }
    let mut update_paths = BTreeSet::new();
    let mut create_paths = BTreeSet::new();
    for target in manifest {
        match target.op {
            FileOp::Update => {
                update_paths.insert(target.path.clone());
            }
            FileOp::Create => {
                create_paths.insert(target.path.clone());
            }
            FileOp::Delete => {}
        }
    }
    if update_paths.is_empty() || create_paths.is_empty() {
        return Err(
            "auto-escalated refactor split requires both op 'update' and op 'create' files".into(),
        );
    }
    Ok((update_paths, create_paths))
}

fn index_staged_buffers<'a>(
    prevalidated: &'a [(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)],
    update_paths: &BTreeSet<String>,
    create_paths: &BTreeSet<String>,
) -> Result<BTreeMap<&'a str, (&'a TicketBufferSession, &'a [u8])>, String> {
    let mut staged_by_path: BTreeMap<&'a str, (&'a TicketBufferSession, &'a [u8])> =
        BTreeMap::new();
    for (path, sess, _committed, stitched) in prevalidated {
        if sess.staged_delete {
            return Err(format!("file '{path}' is staged for deletion"));
        }
        staged_by_path.insert(path.as_str(), (sess, stitched.as_slice()));
    }
    for req_path in update_paths.iter().chain(create_paths.iter()) {
        if !staged_by_path.contains_key(req_path.as_str()) {
            return Err(format!(
                "partial commit rejected: manifest target '{req_path}' must be committed together"
            ));
        }
    }
    Ok(staged_by_path)
}

fn collect_refactor_symbol_surfaces(
    update_paths: &BTreeSet<String>,
    create_paths: &BTreeSet<String>,
    staged_by_path: &BTreeMap<&str, (&TicketBufferSession, &[u8])>,
    cached_surfaces: &BTreeMap<String, (Option<FileParitySurface>, Option<FileParitySurface>)>,
) -> Result<RefactorSurfaces, String> {
    let mut surfaces = RefactorSurfaces {
        before_source_names: BTreeSet::new(),
        after_source_names: BTreeSet::new(),
        after_created_names: BTreeSet::new(),
        before_pub: BTreeMap::new(),
        after_pub: BTreeMap::new(),
    };

    for path in update_paths.iter().chain(create_paths.iter()) {
        let lang = AstLanguage::from_path(path).ok_or_else(|| {
            format!("unsupported language for AST refactor verification on '{path}'")
        })?;
        let (sess, stitched) = staged_by_path
            .get(path.as_str())
            .copied()
            .ok_or_else(|| format!("missing staged buffer for '{path}'"))?;

        let is_update = update_paths.contains(path);
        let cached = cached_surfaces.get(path);

        let owned_after;
        let after_surface = if let Some((_, Some(surf))) = cached {
            surf
        } else {
            let after_text = std::str::from_utf8(stitched)
                .map_err(|_| format!("file '{path}' is not valid UTF-8"))?;
            owned_after = extract_file_parity_surface(after_text, lang)
                .map_err(|e| format!("failed to parse '{path}' after edit: {e}"))?;
            &owned_after
        };

        if is_update {
            let owned_before;
            let before_surface = if let Some((Some(surf), _)) = cached {
                surf
            } else {
                let before_text = std::str::from_utf8(&sess.base_trunk)
                    .map_err(|_| format!("base trunk for '{path}' is not valid UTF-8"))?;
                owned_before = extract_file_parity_surface(before_text, lang)
                    .map_err(|e| format!("failed to parse '{path}' base trunk: {e}"))?;
                &owned_before
            };
            for sym in &before_surface.symbols {
                surfaces.before_source_names.insert(sym.name.clone());
                if let Some(ref hash) = sym.public_contract_hash {
                    *surfaces
                        .before_pub
                        .entry((sym.name.clone(), hash.clone()))
                        .or_insert(0) += 1;
                }
            }
        }

        for sym in &after_surface.symbols {
            if is_update {
                surfaces.after_source_names.insert(sym.name.clone());
            } else {
                surfaces.after_created_names.insert(sym.name.clone());
            }
            if let Some(ref hash) = sym.public_contract_hash {
                *surfaces
                    .after_pub
                    .entry((sym.name.clone(), hash.clone()))
                    .or_insert(0) += 1;
            }
        }
    }

    Ok(surfaces)
}

fn ensure_public_surface_unchanged(
    before_pub: &BTreeMap<(String, String), usize>,
    after_pub: &BTreeMap<(String, String), usize>,
) -> Result<(), String> {
    if after_pub == before_pub {
        return Ok(());
    }
    let added: Vec<String> = after_pub
        .iter()
        .filter(|(key, after_count)| **after_count > before_pub.get(*key).copied().unwrap_or(0))
        .map(|(key, _)| key.0.clone())
        .collect();
    let removed: Vec<String> = before_pub
        .iter()
        .filter(|(key, before_count)| **before_count > after_pub.get(*key).copied().unwrap_or(0))
        .map(|(key, _)| key.0.clone())
        .collect();
    Err(format!(
        "public/visibility surface changed without lead approval (added/changed={added:?}, removed/changed={removed:?})"
    ))
}

/// Enforce Option A strict behavior-preserving constraints on an auto-escalated `refactor` split:
/// all manifest `update` and `create` targets commit together, no file deletion occurs, at least
/// one symbol moves out of a source file into a newly created file without duplicating its
/// definition, and every public `(name, contract_hash)` count matches identically.
///
/// Reuses pre-extracted `cached_surfaces` from Phase 1 to avoid duplicate AST parsing (`T-44.3`).
pub(super) fn verify_behavior_preserving_refactor(
    manifest: &[FileTarget],
    whole_file_deletes: &[String],
    prevalidated: &[(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)],
    cached_surfaces: &BTreeMap<String, (Option<FileParitySurface>, Option<FileParitySurface>)>,
) -> Result<(), String> {
    let (update_paths, create_paths) = partition_refactor_manifest(manifest, whole_file_deletes)?;
    let staged_by_path = index_staged_buffers(prevalidated, &update_paths, &create_paths)?;
    let surfaces = collect_refactor_symbol_surfaces(
        &update_paths,
        &create_paths,
        &staged_by_path,
        cached_surfaces,
    )?;

    let moved_symbol = surfaces.before_source_names.iter().any(|name| {
        surfaces.after_created_names.contains(name) && !surfaces.after_source_names.contains(name)
    });
    if !moved_symbol {
        return Err(
            "expected at least one symbol to move from an op 'update' source file into an op 'create' file without duplicating its definition".into(),
        );
    }

    ensure_public_surface_unchanged(&surfaces.before_pub, &surfaces.after_pub)
}
