//! Phase-1 Commit Parity surface extraction and gate evaluation (`F44` / `T-44.3`).
//!
//! Reuses preflight [`AstTree`] instances for `after` surfaces and shares extracted
//! [`FileParitySurface`] pairs with `refactor_guard` to avoid duplicate tree-sitter parsing.

use std::collections::BTreeMap;
use std::path::Path;

use mcp_studio_ast_engine::{
    AstLanguage, AstTree, FileParitySurface, compare_json_parity, extract_file_parity_surface,
    extract_file_parity_surface_from_tree,
};
use mcp_studio_core::commit_parity::{
    BundleFileEntry, ParityGateDecision, StagedParityFile, TicketParityInput,
    compute_bundle_sha256, evaluate_parity_explanations, evaluate_ticket_commit_parity,
    extract_json_key_paths,
};
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::tickets::{FileOp, FileTarget};

use super::helpers::read_bytes_or_empty_if_not_found;
use super::types::{CommitParityAuditSummary, CommitParityGateInput, TicketBufferSession};

pub(super) struct PreparedPhase1Parity {
    pub(super) bundle_sha256: String,
    pub(super) staged_files: Vec<StagedParityFile>,
    pub(super) cached_surfaces:
        BTreeMap<String, (Option<FileParitySurface>, Option<FileParitySurface>)>,
}

fn is_json_path(path: &str) -> bool {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
        .ends_with(".json")
}

/// Extract deterministic `before`/`after` AST & JSON parity surfaces and `bundle_sha256`
/// across all staged non-delete buffers and whole-file deletes in Phase 1.
pub(super) fn prepare_phase1_parity(
    project_dir: &Path,
    prevalidated: &[(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)],
    prevalidated_trees: &[Option<AstTree>],
    whole_file_deletes: &[String],
) -> Result<PreparedPhase1Parity, String> {
    let mut bundle_entries: Vec<BundleFileEntry<'_>> =
        Vec::with_capacity(prevalidated.len() + whole_file_deletes.len());
    let mut staged_files: Vec<StagedParityFile> =
        Vec::with_capacity(prevalidated.len() + whole_file_deletes.len());
    let mut cached_surfaces: BTreeMap<
        String,
        (Option<FileParitySurface>, Option<FileParitySurface>),
    > = BTreeMap::new();

    for ((path, sess, _, stitched), tree_opt) in prevalidated.iter().zip(prevalidated_trees.iter())
    {
        bundle_entries.push(BundleFileEntry {
            path: path.as_str(),
            deleted: false,
            bytes: stitched.as_slice(),
        });

        let op = if sess.is_new_file {
            FileOp::Create
        } else {
            FileOp::Update
        };

        if let Some(lang) = AstLanguage::from_path(path) {
            let after_text = std::str::from_utf8(stitched)
                .map_err(|_| format!("file '{path}' is not valid UTF-8"))?;
            let after_surface = match tree_opt {
                Some(tree) => extract_file_parity_surface_from_tree(after_text, tree, lang),
                None => extract_file_parity_surface(after_text, lang)
                    .map_err(|e| format!("failed to parse '{path}' for parity check: {e}"))?,
            };
            let before_surface = if sess.is_new_file {
                None
            } else {
                let before_text = std::str::from_utf8(&sess.base_trunk)
                    .map_err(|_| format!("base trunk for '{path}' is not valid UTF-8"))?;
                Some(extract_file_parity_surface(before_text, lang).map_err(|e| {
                    format!("failed to parse '{path}' base trunk for parity check: {e}")
                })?)
            };
            cached_surfaces.insert(
                path.clone(),
                (before_surface.clone(), Some(after_surface.clone())),
            );
            staged_files.push(StagedParityFile {
                path: path.clone(),
                op,
                before_surface,
                after_surface: Some(after_surface),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            });
        } else if is_json_path(path) {
            let after_text = std::str::from_utf8(stitched)
                .map_err(|_| format!("JSON file '{path}' is not valid UTF-8"))?;
            let after_val: serde_json::Value = serde_json::from_str(after_text)
                .map_err(|e| format!("invalid JSON in '{path}' after edit: {e}"))?;
            let after_json_keys = extract_json_key_paths(&after_val);

            let (before_json_keys, json_diff) = if sess.is_new_file || sess.base_trunk.is_empty() {
                (Vec::new(), None)
            } else {
                let before_text = std::str::from_utf8(&sess.base_trunk)
                    .map_err(|_| format!("JSON base trunk for '{path}' is not valid UTF-8"))?;
                if before_text.trim().is_empty() {
                    (Vec::new(), None)
                } else {
                    let before_val: serde_json::Value =
                        serde_json::from_str(before_text).map_err(|e| {
                            format!("invalid base JSON in '{path}' for parity check: {e}")
                        })?;
                    let b_keys = extract_json_key_paths(&before_val);
                    let diff = compare_json_parity(&before_val, &after_val);
                    (b_keys, Some(diff))
                }
            };
            staged_files.push(StagedParityFile {
                path: path.clone(),
                op,
                before_surface: None,
                after_surface: None,
                json_diff,
                before_json_keys,
                after_json_keys,
            });
        } else {
            staged_files.push(StagedParityFile {
                path: path.clone(),
                op,
                before_surface: None,
                after_surface: None,
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            });
        }
    }

    for del_path in whole_file_deletes {
        bundle_entries.push(BundleFileEntry {
            path: del_path.as_str(),
            deleted: true,
            bytes: &[],
        });

        let disk_bytes = read_bytes_or_empty_if_not_found(&project_dir.join(del_path), del_path)?;
        if let Some(lang) = AstLanguage::from_path(del_path) {
            let before_surface = if disk_bytes.is_empty() {
                None
            } else {
                let before_text = std::str::from_utf8(&disk_bytes)
                    .map_err(|_| format!("deleted file '{del_path}' is not valid UTF-8"))?;
                Some(extract_file_parity_surface(before_text, lang).map_err(|e| {
                    format!("failed to parse deleted file '{del_path}' for parity check: {e}")
                })?)
            };
            staged_files.push(StagedParityFile {
                path: del_path.clone(),
                op: FileOp::Delete,
                before_surface,
                after_surface: None,
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            });
        } else if is_json_path(del_path) {
            let before_json_keys = if disk_bytes.is_empty() {
                Vec::new()
            } else {
                let before_text = std::str::from_utf8(&disk_bytes)
                    .map_err(|_| format!("deleted JSON file '{del_path}' is not valid UTF-8"))?;
                if before_text.trim().is_empty() {
                    Vec::new()
                } else {
                    let before_val: serde_json::Value = serde_json::from_str(before_text)
                        .map_err(|e| format!("invalid deleted JSON '{del_path}': {e}"))?;
                    extract_json_key_paths(&before_val)
                }
            };
            staged_files.push(StagedParityFile {
                path: del_path.clone(),
                op: FileOp::Delete,
                before_surface: None,
                after_surface: None,
                json_diff: None,
                before_json_keys,
                after_json_keys: Vec::new(),
            });
        } else {
            staged_files.push(StagedParityFile {
                path: del_path.clone(),
                op: FileOp::Delete,
                before_surface: None,
                after_surface: None,
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            });
        }
    }

    let bundle_sha256 = compute_bundle_sha256(&bundle_entries);
    Ok(PreparedPhase1Parity {
        bundle_sha256,
        staged_files,
        cached_surfaces,
    })
}

/// Return `true` when `manifest` declares both `update` and `create` targets, at least one
/// `update` is staged, and one or more `create` targets are not staged yet.
pub(super) fn is_partial_split_staged(
    manifest: &[FileTarget],
    prevalidated: &[(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)],
) -> bool {
    let staged_has_update = prevalidated.iter().any(|(_, s, _, _)| !s.is_new_file);
    if !staged_has_update {
        return false;
    }
    let has_manifest_update = manifest.iter().any(|t| t.op == FileOp::Update);
    if !has_manifest_update {
        return false;
    }
    manifest.iter().any(|t| {
        t.op == FileOp::Create
            && !prevalidated
                .iter()
                .any(|(p, _, _, _)| p.trim_start_matches("./") == t.path.trim_start_matches("./"))
    })
}

/// Evaluate Layer-1 & Layer-2 Commit Parity Gate against prepared Phase-1 surfaces.
///
/// When an active one-time human approval bound to `approved_bundle_sha256` exists (`T-44.5`),
/// an exact 100% hash match allows publishing cleanly, while any 1-byte mismatch fails closed
/// with `commit_parity_approval_mismatch` so the stale approval is immediately invalidated.
pub(super) fn evaluate_phase1_commit_parity(
    manifest: &[FileTarget],
    prepared: &PreparedPhase1Parity,
    parity_in: &CommitParityGateInput<'_>,
) -> Result<CommitParityAuditSummary, String> {
    let report = evaluate_ticket_commit_parity(&TicketParityInput {
        manifest,
        files: &prepared.staged_files,
        split_mappings: parity_in.split_mappings,
        external_callers: parity_in.external_callers,
    });

    if let Some(approved_sha) = parity_in.approved_bundle_sha256 {
        if prepared.bundle_sha256 == approved_sha {
            return Ok(CommitParityAuditSummary {
                bundle_sha256: prepared.bundle_sha256.clone(),
                auto_approved: false,
                human_approved: true,
                verified_notes: vec![format!("human_approved:{approved_sha}")],
                split_matches_count: report.split_matches.len(),
            });
        }
        let payload = serde_json::json!({
            "approved_bundle_sha256": approved_sha,
            "actual_bundle_sha256": prepared.bundle_sha256,
            "report": report,
        });
        return Err(format!("commit_parity_approval_mismatch: {payload}"));
    }

    let decision =
        evaluate_parity_explanations(report, &prepared.staged_files, parity_in.explanations);

    match decision {
        ParityGateDecision::Pass { report } => Ok(CommitParityAuditSummary {
            bundle_sha256: prepared.bundle_sha256.clone(),
            auto_approved: false,
            human_approved: false,
            verified_notes: Vec::new(),
            split_matches_count: report.split_matches.len(),
        }),
        ParityGateDecision::AutoApproveVerified {
            report,
            verified_notes,
        } => Ok(CommitParityAuditSummary {
            bundle_sha256: prepared.bundle_sha256.clone(),
            auto_approved: true,
            human_approved: false,
            verified_notes,
            split_matches_count: report.split_matches.len(),
        }),
        ParityGateDecision::RejectToTicket {
            code,
            reason,
            report,
            explanation_errors,
        } => {
            let payload = serde_json::json!({
                "code": code,
                "reason": reason,
                "bundle_sha256": prepared.bundle_sha256,
                "report": report,
                "explanation_errors": explanation_errors,
            });
            Err(format!("commit_parity_rejected: {payload}"))
        }
        ParityGateDecision::EscalateHuman {
            report,
            explanations,
            escalation_reasons,
        } => {
            let payload = serde_json::json!({
                "bundle_sha256": prepared.bundle_sha256,
                "report": report,
                "explanations": explanations,
                "escalation_reasons": escalation_reasons,
            });
            Err(format!("commit_parity_escalate_human: {payload}"))
        }
    }
}
