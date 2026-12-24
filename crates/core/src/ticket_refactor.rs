//! Pure topology, lock-granularity, and deterministic scope-expansion rules for refactor split
//! tickets (`AUD-D40-03`, `AUD-D40-04`, `AUD-D40-07`, `FR-18.10`).

use std::collections::HashSet;

use crate::tickets::{
    FileOp, FileTarget, ManifestError, normalize_manifest_path, validate_file_targets,
};

fn split_parent_and_stem(path: &str) -> (&str, &str) {
    let (parent, filename) = match path.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", path),
    };
    let stem = match filename.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => filename,
    };
    (parent, stem)
}

fn is_module_root_stem(stem: &str) -> bool {
    matches!(stem, "mod" | "lib" | "main" | "index" | "__init__")
}

fn is_sibling_or_submodule_of(created: &str, source: &str) -> bool {
    if created == source {
        return false;
    }
    let (created_parent, _) = split_parent_and_stem(created);
    let (src_parent, src_stem) = split_parent_and_stem(source);
    if created_parent == src_parent {
        return true;
    }
    if is_module_root_stem(src_stem) {
        if src_parent.is_empty() {
            return true;
        }
        return created_parent
            .strip_prefix(src_parent)
            .is_some_and(|rest| rest.starts_with('/'));
    }
    let sub_prefix = if src_parent.is_empty() {
        src_stem.to_string()
    } else {
        format!("{src_parent}/{src_stem}")
    };
    created_parent == sub_prefix
        || created_parent
            .strip_prefix(&sub_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validate strict file topology for emergency / auto-escalated `refactor` splits (`AUD-D40-03`):
/// - Must contain at least one `op: "update"` source file and one `op: "create"` split target.
/// - Forbids any `op: "delete"` entry.
/// - Every `op: "create"` path must be a sibling or submodule of an `op: "update"` source file.
pub fn validate_emergency_refactor_topology(targets: &[FileTarget]) -> Result<(), ManifestError> {
    if targets.is_empty() {
        return Err(ManifestError::EmptyFiles);
    }
    let mut update_paths = Vec::new();
    let mut create_paths = Vec::new();
    for target in targets {
        let path = normalize_manifest_path(&target.path)?;
        match target.op {
            FileOp::Delete => {
                return Err(ManifestError::ConflictingFileOps {
                    path,
                    reason: "emergency refactor split forbids op 'delete'".into(),
                });
            }
            FileOp::Update => {
                if !update_paths.contains(&path) {
                    update_paths.push(path);
                }
            }
            FileOp::Create => {
                if !create_paths.contains(&path) {
                    create_paths.push(path);
                }
            }
        }
    }
    if update_paths.is_empty() {
        return Err(ManifestError::InvalidFilesPayload(
            "emergency refactor split requires at least one op 'update' source file".into(),
        ));
    }
    if create_paths.is_empty() {
        return Err(ManifestError::InvalidFilesPayload(
            "emergency refactor split requires at least one op 'create' target file".into(),
        ));
    }
    for created in &create_paths {
        if !update_paths
            .iter()
            .any(|src| is_sibling_or_submodule_of(created, src))
        {
            return Err(ManifestError::InvalidPath(format!(
                "emergency refactor op 'create' target '{created}' must be a sibling or submodule of an op 'update' source file"
            )));
        }
    }
    Ok(())
}

/// Require file-level locks (`symbol: None`) on every existing-file source entry of a refactor
/// split ticket (`AUD-D40-07`): moving symbols between files touches imports and `mod`
/// declarations across the whole source file, so a symbol-scoped lock is too narrow.
pub fn validate_split_source_file_locks(targets: &[FileTarget]) -> Result<(), ManifestError> {
    for target in targets {
        if target.op == FileOp::Create || target.symbol.is_none() {
            continue;
        }
        let path = normalize_manifest_path(&target.path)?;
        return Err(ManifestError::InvalidSymbol(format!(
            "refactor split source file '{path}' must use a file-level lock (symbol must be null)"
        )));
    }
    Ok(())
}

/// Deterministically derive the scope additions for a blocked ticket `A` solely from `op: "create"`
/// entries of refactor split ticket `B` (`AUD-D40-04`). Returns `(additions, merged_targets)`.
pub fn derive_blocked_ticket_scope_expansion(
    blocked_targets: &[FileTarget],
    split_targets: &[FileTarget],
) -> Result<(Vec<FileTarget>, Vec<FileTarget>), ManifestError> {
    let mut additions: Vec<FileTarget> = Vec::new();
    let mut seen_added = HashSet::new();
    for target in split_targets {
        if target.op != FileOp::Create {
            continue;
        }
        let path = normalize_manifest_path(&target.path)?;
        if target.symbol.is_some() {
            return Err(ManifestError::InvalidSymbol(format!(
                "op 'create' on '{path}' must not specify a symbol"
            )));
        }
        if !seen_added.insert(path.clone()) {
            continue;
        }
        let mut already_covered = false;
        for bt in blocked_targets {
            if normalize_manifest_path(&bt.path)? == path
                && matches!(bt.op, FileOp::Update | FileOp::Create)
                && bt.symbol.is_none()
            {
                already_covered = true;
                break;
            }
        }
        if !already_covered {
            additions.push(FileTarget {
                op: FileOp::Update,
                path,
                symbol: None,
            });
        }
    }
    if additions.is_empty() {
        return Ok((Vec::new(), blocked_targets.to_vec()));
    }
    let mut merged = blocked_targets.to_vec();
    merged.extend(additions.iter().cloned());
    let validated = validate_file_targets(merged)?;
    Ok((additions, validated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_d40_4_validate_emergency_refactor_topology_rules() {
        let mk = |op, path: &str| FileTarget {
            op,
            path: path.to_string(),
            symbol: None,
        };

        // Sibling and direct/nested submodule of source file pass.
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "crates/server/src/tools/foo.rs"),
                mk(FileOp::Create, "crates/server/src/tools/foo_helpers.rs"),
                mk(FileOp::Create, "crates/server/src/tools/foo/sub.rs"),
                mk(FileOp::Create, "crates/server/src/tools/foo/nested/bar.rs"),
            ])
            .is_ok()
        );

        // Module root (`mod.rs`, `lib.rs`, `index.ts`, `__init__.py`) allows nested children in same subtree.
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "crates/a/src/lib.rs"),
                mk(FileOp::Create, "crates/a/src/helpers.rs"),
                mk(FileOp::Create, "crates/a/src/sub/helpers.rs"),
            ])
            .is_ok()
        );
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "foo.rs"),
                mk(FileOp::Create, "foo/helpers.rs"),
            ])
            .is_ok()
        );

        // Reject delete, missing update, missing create, unrelated subdir, parent dir, and cross-crate.
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "src/foo.rs"),
                mk(FileOp::Create, "src/foo_helpers.rs"),
                mk(FileOp::Delete, "src/old.rs"),
            ])
            .is_err()
        );
        assert!(validate_emergency_refactor_topology(&[mk(FileOp::Create, "src/foo.rs")]).is_err());
        assert!(validate_emergency_refactor_topology(&[mk(FileOp::Update, "src/foo.rs")]).is_err());
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "src/tools/foo.rs"),
                mk(FileOp::Create, "src/tools/foo_other/bar.rs"),
            ])
            .is_err()
        );
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "src/tools/foo.rs"),
                mk(FileOp::Create, "src/bar.rs"),
            ])
            .is_err()
        );
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "crates/a/src/foo.rs"),
                mk(FileOp::Create, "crates/b/src/bar.rs"),
            ])
            .is_err()
        );
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "crates/a/src/lib.rs"),
                mk(FileOp::Create, "crates/a/outside.rs"),
            ])
            .is_err()
        );
        assert!(
            validate_emergency_refactor_topology(&[
                mk(FileOp::Update, "foo.rs"),
                mk(FileOp::Create, "other/bar.rs"),
            ])
            .is_err()
        );
    }

    #[test]
    fn t_d40_5_derive_blocked_ticket_scope_expansion_is_deterministic() {
        let mk = |op, path: &str, sym: Option<&str>| FileTarget {
            op,
            path: path.to_string(),
            symbol: sym.map(str::to_string),
        };
        let blocked = vec![mk(FileOp::Update, "src/foo.rs", Some("run"))];
        let split = vec![
            mk(FileOp::Update, "src/foo.rs", None),
            mk(FileOp::Create, "./src/foo_helpers.rs", None),
            mk(FileOp::Create, "src/foo_helpers.rs", None), // dup normalized
            mk(FileOp::Create, "src/foo/sub.rs", None),
            mk(FileOp::Update, "src/unrelated.rs", None), // ignored: not Create
        ];
        let (additions, merged) = derive_blocked_ticket_scope_expansion(&blocked, &split).unwrap();
        assert_eq!(
            additions,
            vec![
                mk(FileOp::Update, "src/foo_helpers.rs", None),
                mk(FileOp::Update, "src/foo/sub.rs", None),
            ]
        );
        assert_eq!(merged.len(), 3);

        // Already-covered whole-file target is not duplicated.
        let (add2, merged2) = derive_blocked_ticket_scope_expansion(&merged, &split).unwrap();
        assert!(add2.is_empty());
        assert_eq!(merged2.len(), 3);

        // Symbol-bearing `Create` target is rejected.
        let bad = derive_blocked_ticket_scope_expansion(
            &blocked,
            &[mk(FileOp::Create, "src/x.rs", Some("sym"))],
        );
        assert!(bad.is_err());

        // Symbol conflict against an existing blocked entry is rejected by validate_file_targets.
        let conflict = derive_blocked_ticket_scope_expansion(
            &blocked,
            &[mk(FileOp::Create, "src/foo.rs", None)],
        );
        assert!(conflict.is_err());
    }

    #[test]
    fn t_d40_8_split_source_entries_require_file_level_locks() {
        let mk = |op, path: &str, sym: Option<&str>| FileTarget {
            op,
            path: path.to_string(),
            symbol: sym.map(str::to_string),
        };

        // Whole-file source entries pass; `create` never carries a symbol anyway.
        assert!(
            validate_split_source_file_locks(&[
                mk(FileOp::Update, "src/foo.rs", None),
                mk(FileOp::Create, "src/foo_helpers.rs", None),
            ])
            .is_ok()
        );

        // Symbol-scoped `update` or `delete` source entries are rejected.
        for bad in [
            mk(FileOp::Update, "src/foo.rs", Some("run")),
            mk(FileOp::Delete, "src/old.rs", Some("legacy")),
        ] {
            let err = validate_split_source_file_locks(&[
                bad.clone(),
                mk(FileOp::Create, "src/x.rs", None),
            ])
            .unwrap_err();
            assert!(
                matches!(err, ManifestError::InvalidSymbol(ref m) if m.contains("file-level lock")),
                "unexpected error: {err:?}"
            );
        }
    }
}
