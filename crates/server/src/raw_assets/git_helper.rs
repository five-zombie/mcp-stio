//! Non-destructive, idempotent `.gitignore` / `.gitattributes` (Git LFS) helper (`F42b`).
//!
//! Safety invariants:
//! - Writes strictly inside the canonicalized workspace `project_dir`.
//! - Rejects symlinked `.gitignore` / `.gitattributes` files and files larger than `1 MiB`.
//! - Uses explicit start/end markers so existing user rules outside the managed block are
//!   preserved verbatim, and fails closed if markers are malformed or unmatched.
//! - Uses atomic temp-file write + rename inside `project_dir`.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::knowledges::effective_knowledge_dir;

use super::specs::find_executable_on_path;
use super::{AssetError, RAW_ASSETS_DIR};

pub const GIT_BLOCK_START: &str = "# mcp-studio:raw-assets:start";
pub const GIT_BLOCK_END: &str = "# mcp-studio:raw-assets:end";
const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;
static GIT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitConfigMode {
    Gitignore,
    GitLfs,
}

impl GitConfigMode {
    pub fn parse(raw: &str) -> Result<Self, AssetError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gitignore" => Ok(Self::Gitignore),
            "git_lfs" | "git-lfs" | "lfs" => Ok(Self::GitLfs),
            _ => Err(AssetError::InvalidParams(
                "mode must be 'gitignore' or 'git_lfs'".to_string(),
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gitignore => "gitignore",
            Self::GitLfs => "git_lfs",
        }
    }

    pub const fn target_filename(self) -> &'static str {
        match self {
            Self::Gitignore => ".gitignore",
            Self::GitLfs => ".gitattributes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitConfigOutcome {
    pub mode: &'static str,
    pub file: &'static str,
    pub changed: bool,
    pub managed_block: String,
    pub git_lfs_installed: bool,
    pub hint: Option<&'static str>,
}

fn managed_block_for(mode: GitConfigMode, kdir: &str) -> String {
    match mode {
        GitConfigMode::Gitignore => {
            format!("{GIT_BLOCK_START}\n{kdir}/{RAW_ASSETS_DIR}/videos/\n{GIT_BLOCK_END}\n")
        }
        GitConfigMode::GitLfs => format!(
            "{GIT_BLOCK_START}\n{kdir}/{RAW_ASSETS_DIR}/videos/** filter=lfs diff=lfs merge=lfs -text\n{kdir}/{RAW_ASSETS_DIR}/raws/*.pdf filter=lfs diff=lfs merge=lfs -text\n{GIT_BLOCK_END}\n"
        ),
    }
}

fn merge_managed_block(existing: &str, block: &str) -> Result<String, AssetError> {
    let start_pos = existing.find(GIT_BLOCK_START);
    let end_pos = existing.find(GIT_BLOCK_END);

    match (start_pos, end_pos) {
        (Some(start), Some(end)) if start < end => {
            let after_end = end + GIT_BLOCK_END.len();
            let tail_start = if existing[after_end..].starts_with("\r\n") {
                after_end + 2
            } else if existing[after_end..].starts_with('\n') {
                after_end + 1
            } else {
                after_end
            };
            let mut out = String::with_capacity(existing.len() + block.len());
            out.push_str(&existing[..start]);
            out.push_str(block);
            out.push_str(&existing[tail_start..]);
            Ok(out)
        }
        (None, None) => {
            if existing.is_empty() {
                return Ok(block.to_string());
            }
            let mut out = String::with_capacity(existing.len() + block.len() + 2);
            out.push_str(existing);
            if !existing.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(block);
            Ok(out)
        }
        _ => Err(AssetError::InvalidAsset(
            "malformed mcp-studio raw-assets marker block; please fix markers manually".to_string(),
        )),
    }
}

pub fn has_raw_assets_git_rule(project_dir: &Path, kdir: &str) -> bool {
    let videos_rel = format!("{kdir}/{RAW_ASSETS_DIR}/videos/");
    let videos_glob = format!("{kdir}/{RAW_ASSETS_DIR}/videos/**");

    for (filename, needle) in [
        (".gitignore", videos_rel.as_str()),
        (".gitattributes", videos_glob.as_str()),
    ] {
        let path = project_dir.join(filename);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_GIT_CONFIG_BYTES {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path)
            && content
                .lines()
                .map(str::trim)
                .any(|line| !line.starts_with('#') && line.contains(needle))
        {
            return true;
        }
    }
    false
}

pub fn apply_git_raw_assets_config(
    project_dir: &Path,
    knowledge_dir: &str,
    mode: GitConfigMode,
) -> Result<GitConfigOutcome, AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let canon_project = fs::canonicalize(project_dir)
        .map_err(|e| AssetError::Boundary(format!("project_dir is not accessible: {e}")))?;

    let target_name = mode.target_filename();
    let target_path = canon_project.join(target_name);
    let existing = match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AssetError::Boundary(format!(
                    "symlinked {target_name} is forbidden"
                )));
            }
            if !meta.is_file() {
                return Err(AssetError::InvalidAsset(format!(
                    "{target_name} is not a regular file"
                )));
            }
            if meta.len() > MAX_GIT_CONFIG_BYTES {
                return Err(AssetError::PayloadTooLarge(format!(
                    "{target_name} exceeds {MAX_GIT_CONFIG_BYTES} bytes"
                )));
            }
            let canon_target = fs::canonicalize(&target_path).map_err(|e| {
                AssetError::Boundary(format!("failed to canonicalize {target_name}: {e}"))
            })?;
            if !canon_target.starts_with(&canon_project) {
                return Err(AssetError::Boundary(format!(
                    "{target_name} escapes project_dir boundary"
                )));
            }
            fs::read_to_string(&canon_target)
                .map_err(|e| AssetError::Io(format!("failed reading {target_name}: {e}")))?
        }
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(AssetError::Io(format!(
                "failed inspecting {target_name}: {e}"
            )));
        }
    };

    let block = managed_block_for(mode, &kdir);
    let updated = merge_managed_block(&existing, &block)?;
    let changed = updated != existing;

    if changed {
        let seq = GIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = canon_project.join(format!(
            ".mcp-studio-git-{target_name}.{}-{seq}.tmp",
            std::process::id()
        ));
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| AssetError::Io(format!("failed creating temp file: {e}")))?;
        if let Err(e) = tmp_file
            .write_all(updated.as_bytes())
            .and_then(|_| tmp_file.sync_all())
        {
            mcp_studio_core::remove_temp_file(&tmp_path);
            return Err(AssetError::Io(format!(
                "failed writing temp {target_name}: {e}"
            )));
        }
        drop(tmp_file);
        if let Err(e) = fs::rename(&tmp_path, &target_path) {
            mcp_studio_core::remove_temp_file(&tmp_path);
            return Err(AssetError::Io(format!(
                "failed atomically updating {target_name}: {e}"
            )));
        }
        #[cfg(unix)]
        if let Ok(dir) = File::open(&canon_project) {
            mcp_studio_core::sync_dir_best_effort(&dir);
        }
    }

    let path_var = std::env::var_os("PATH");
    let git_lfs_installed = find_executable_on_path(path_var.as_deref(), "git-lfs").is_some();
    let hint = if matches!(mode, GitConfigMode::GitLfs) && !git_lfs_installed {
        Some("Install git-lfs and run 'git lfs install' in the repository to activate LFS tracking")
    } else if matches!(mode, GitConfigMode::GitLfs) {
        Some("Run 'git lfs install' once in the repository if LFS hooks are not yet enabled")
    } else {
        None
    };

    Ok(GitConfigOutcome {
        mode: mode.as_str(),
        file: target_name,
        changed,
        managed_block: block,
        git_lfs_installed,
        hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_proj(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcp-raw-assets-git-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn f42b_gitignore_and_git_lfs_merge_is_idempotent_and_preserves_user_rules() {
        let proj = temp_proj("merge");
        fs::write(proj.join(".gitignore"), "target/\nnode_modules").unwrap();

        let r1 =
            apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::Gitignore).unwrap();
        assert!(r1.changed);
        let content1 = fs::read_to_string(proj.join(".gitignore")).unwrap();
        assert!(content1.starts_with("target/\nnode_modules\n"));
        assert!(content1.contains(".knowledges/raw-assets/videos/"));
        assert!(has_raw_assets_git_rule(&proj, ".knowledges"));

        let r2 =
            apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::Gitignore).unwrap();
        assert!(!r2.changed);
        assert_eq!(
            fs::read_to_string(proj.join(".gitignore")).unwrap(),
            content1
        );

        // Updating custom knowledge_dir replaces only the managed block.
        let r3 = apply_git_raw_assets_config(&proj, "docs/knl", GitConfigMode::Gitignore).unwrap();
        assert!(r3.changed);
        let content3 = fs::read_to_string(proj.join(".gitignore")).unwrap();
        assert!(content3.contains("docs/knl/raw-assets/videos/"));
        assert!(!content3.contains(".knowledges/raw-assets/videos/"));
        assert!(content3.starts_with("target/\nnode_modules\n"));

        // Git LFS writes .gitattributes idempotently.
        let lfs1 =
            apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::GitLfs).unwrap();
        assert!(lfs1.changed);
        let lfs2 =
            apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::GitLfs).unwrap();
        assert!(!lfs2.changed);
        let attrs = fs::read_to_string(proj.join(".gitattributes")).unwrap();
        assert!(attrs.contains(".knowledges/raw-assets/videos/** filter=lfs"));
        assert!(attrs.contains(".knowledges/raw-assets/raws/*.pdf filter=lfs"));

        mcp_studio_core::remove_temp_dir(&proj);
    }

    #[test]
    fn f42b_rejects_malformed_markers_and_symlinks() {
        let proj = temp_proj("guards");
        fs::write(
            proj.join(".gitignore"),
            format!("{GIT_BLOCK_START}\nbroken\n"),
        )
        .unwrap();
        let err = apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::Gitignore)
            .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(_)));

        #[cfg(unix)]
        {
            let outside = temp_proj("outside");
            let secret_target = outside.join("target.txt");
            fs::write(&secret_target, "untouched").unwrap();
            let attrs = proj.join(".gitattributes");
            std::os::unix::fs::symlink(&secret_target, &attrs).unwrap();
            let sym_err = apply_git_raw_assets_config(&proj, ".knowledges", GitConfigMode::GitLfs)
                .unwrap_err();
            assert!(matches!(sym_err, AssetError::Boundary(_)));
            assert_eq!(fs::read_to_string(&secret_target).unwrap(), "untouched");
            mcp_studio_core::remove_temp_dir(&outside);
        }

        mcp_studio_core::remove_temp_dir(&proj);
    }
}
