//! Pure topology rules for emergency refactor split tickets (`AUD-D40-03`, `FR-18.10`).

use crate::tickets::{FileOp, FileTarget, ManifestError, normalize_manifest_path};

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
}
