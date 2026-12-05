//! Scope policy, path & symlink guard, and cross-workspace isolation
//! (F3b: T-3.8, T-3.9; features/security-routing.md, D21).
//!
//! Principles:
//! - Deny by default for paths outside `project_dir`, symlinks escaping the root,
//!   mutations outside `trusted_dir_projects`, `ignored_paths`, and tools outside
//!   the allowlist / inside the denylist.
//! - One agent, one workspace for writes (D21); cross-workspace writes are
//!   always rejected; cross reads only for a limited set of read-only tools.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Limited read-only tools allowed for cross-workspace reads (D21).
pub const CROSS_WORKSPACE_READ_TOOLS: &[&str] = &[
    "code.grep",
    "code.symbol",
    "code.preview",
    "symbol.find",
    "symbol.overview",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPolicyError {
    EmptyPath,
    InvalidPath,
    PathTraversal,
    SymlinkEscape,
    OutsideProjectRoot,
    IgnoredPath,
    UntrustedProjectDir,
    Io(String),
}

impl std::fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathPolicyError::EmptyPath => write!(f, "path must not be empty"),
            PathPolicyError::InvalidPath => write!(f, "invalid path"),
            PathPolicyError::PathTraversal => write!(f, "path traversal is rejected"),
            PathPolicyError::SymlinkEscape => {
                write!(f, "symlink escaping the directory boundary is rejected")
            }
            PathPolicyError::OutsideProjectRoot => write!(f, "path is outside the project root"),
            PathPolicyError::IgnoredPath => write!(f, "path is in ignored_paths"),
            PathPolicyError::UntrustedProjectDir => {
                write!(f, "project directory is outside trusted_dir_projects")
            }
            PathPolicyError::Io(m) => write!(f, "path I/O failed: {m}"),
        }
    }
}

/// Validate and canonicalize `project_dir` against `trusted_dir_projects`.
///
/// Rejects a directory that does not exist, is not a directory, or (after
/// symlink resolution) is not within any `trusted_dirs`. If `trusted_dirs` is
/// empty → deny by default (`UntrustedProjectDir`).
pub fn validate_project_dir(
    project_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if project_dir.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    let canonical =
        std::fs::canonicalize(project_dir).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canonical.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }
    if !is_within_trusted_dirs(&canonical, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }
    Ok(canonical)
}

/// Check whether `canonical_dir` is inside one of the `trusted_dirs`
/// (each canonicalized so symlinks cannot bypass the check).
pub fn is_within_trusted_dirs(
    canonical_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<bool, PathPolicyError> {
    if trusted_dirs.is_empty() {
        return Ok(false);
    }
    for root in trusted_dirs {
        if let Ok(canon_root) = std::fs::canonicalize(root)
            && canonical_dir.starts_with(&canon_root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolve a relative path inside `project_root` with:
/// 1. Reject empty paths, NUL bytes, absolute paths, and `..` traversal.
/// 2. Symlink guard: every component (including a new target that does not yet
///    exist, checked via the nearest ancestor) must not escape `project_root`.
/// 3. `ignored_paths`: reject if the relative path matches an ignore pattern.
/// 4. For `is_mutation == true`: ensure `project_root` is in `trusted_dirs`.
pub fn resolve_safe_path(
    project_root: &Path,
    rel_path: &str,
    ignored_paths: &[String],
    is_mutation: bool,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if rel_path.is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    if rel_path.contains('\0') {
        return Err(PathPolicyError::InvalidPath);
    }

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(PathPolicyError::PathTraversal);
    }

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => clean_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::PathTraversal);
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }

    let canon_root =
        std::fs::canonicalize(project_root).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canon_root.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }

    if is_mutation && !is_within_trusted_dirs(&canon_root, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }

    let rel_norm = clean_rel.to_string_lossy().replace('\\', "/");
    if is_ignored(&rel_norm, ignored_paths) {
        return Err(PathPolicyError::IgnoredPath);
    }

    // Check every segment that already exists on disk: if a symlink escapes the root → reject.
    let mut cur = canon_root.clone();
    let mut remaining = Vec::new();
    let mut found_missing = false;

    for comp in clean_rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(PathPolicyError::PathTraversal);
        };
        if found_missing {
            remaining.push(seg.to_os_string());
            continue;
        }
        let next = cur.join(seg);
        match std::fs::symlink_metadata(&next) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    let resolved =
                        std::fs::canonicalize(&next).map_err(|_| PathPolicyError::SymlinkEscape)?;
                    if !resolved.starts_with(&canon_root) {
                        return Err(PathPolicyError::SymlinkEscape);
                    }
                    cur = resolved;
                } else {
                    cur = next;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                found_missing = true;
                remaining.push(seg.to_os_string());
            }
            Err(e) => return Err(PathPolicyError::Io(e.to_string())),
        }
    }

    let mut final_path = if cur.exists() {
        std::fs::canonicalize(&cur).map_err(|e| PathPolicyError::Io(e.to_string()))?
    } else {
        cur
    };
    if !final_path.starts_with(&canon_root) {
        return Err(PathPolicyError::OutsideProjectRoot);
    }
    for seg in remaining {
        final_path.push(seg);
    }

    // Ensure the final result is not ignored_paths either, in case a symlink points
    // to an ignored path inside the project root.
    if let Ok(rel_after) = final_path.strip_prefix(&canon_root) {
        let norm_after = rel_after.to_string_lossy().replace('\\', "/");
        if is_ignored(&norm_after, ignored_paths) {
            return Err(PathPolicyError::IgnoredPath);
        }
    }

    Ok(final_path)
}

/// Check whether `rel_norm` (`/` separator) matches any `ignored_paths` pattern.
pub fn is_ignored(rel_norm: &str, patterns: &[String]) -> bool {
    let rel_norm = rel_norm.trim_start_matches('/');
    let segments: Vec<&str> = rel_norm.split('/').collect();
    for raw in patterns {
        let p = raw.trim().trim_start_matches('/').trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        if let Some(ext) = p.strip_prefix('*') {
            if rel_norm.ends_with(ext) || segments.iter().any(|s| s.ends_with(ext)) {
                return true;
            }
            continue;
        }
        if let Some(pref) = p.strip_suffix('*') {
            if rel_norm.starts_with(pref) || segments.iter().any(|s| s.starts_with(pref)) {
                return true;
            }
            continue;
        }
        if rel_norm == p
            || rel_norm.starts_with(&format!("{p}/"))
            || (!p.contains('/') && segments.contains(&p))
        {
            return true;
        }
    }
    false
}

/// Per-workspace tool allowlist/denylist policy (evaluated before the queue).
#[derive(Debug, Clone, Default)]
pub struct ToolPolicy {
    /// When `Some`, only tools in this set are allowed (deny by default).
    pub allowlist: Option<HashSet<String>>,
    /// Denylist always wins over allowlist.
    pub denylist: HashSet<String>,
}

impl ToolPolicy {
    pub fn allow_all() -> Self {
        Self::default()
    }

    pub fn with_allowlist<I, S>(tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowlist: Some(tools.into_iter().map(Into::into).collect()),
            denylist: HashSet::new(),
        }
    }

    pub fn deny(mut self, tool: impl Into<String>) -> Self {
        self.denylist.insert(tool.into());
        self
    }

    pub fn is_allowed(&self, tool: &str) -> bool {
        if self.denylist.contains(tool) {
            return false;
        }
        match &self.allowlist {
            Some(allow) => allow.contains(tool),
            None => true,
        }
    }
}

/// Shells and disk-mutating binaries forbidden from `job.start` (D28 / T-9.6).
/// Code and knowledge mutations must go through `virtual:write` or `knowledges:write`.
pub const FORBIDDEN_JOB_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "rm",
    "rmdir",
    "mv",
    "cp",
    "dd",
    "tee",
    "patch",
    "sed",
    "awk",
    "gawk",
    "perl",
    "python",
    "python3",
    "node",
    "ruby",
    "git",
    "chmod",
    "chown",
    "chgrp",
    "ln",
    "mkdir",
    "touch",
    "truncate",
    "install",
    "tar",
    "unzip",
    "zip",
    "curl",
    "wget",
];

/// Returns `true` if `program` is a forbidden shell or disk-mutating binary (T-9.6).
/// Inspects the basename so path-prefixed forms (`/bin/sh`, `./rm`) are also blocked.
pub fn is_forbidden_job_program(program: &str) -> bool {
    if program.is_empty()
        || program
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
        || program.contains("..")
    {
        return true;
    }
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    FORBIDDEN_JOB_PROGRAMS.contains(&base.as_str()) || FORBIDDEN_JOB_PROGRAMS.contains(&stem)
}

/// Per-workspace command allowlist for `job.start` (default-deny).
///
/// Rules:
/// - Empty allowlist denies every program.
/// - Programs containing whitespace, NUL, CR/LF, or `..` are always rejected.
/// - Bare allowlist entries (e.g. `"cargo"`) only match a bare program name (never
///   `./cargo` or `/tmp/cargo`), preventing path-spoofing bypasses.
/// - Explicit-path allowlist entries (containing `/` or `\`) require an exact match.
#[derive(Debug, Clone, Default)]
pub struct JobCommandPolicy {
    pub allowed_programs: HashSet<String>,
}

impl JobCommandPolicy {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn with_allowlist<I, S>(programs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let allowed_programs = programs
            .into_iter()
            .map(|p| p.into().trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        Self { allowed_programs }
    }

    pub fn is_allowed(&self, program: &str) -> bool {
        if is_forbidden_job_program(program) {
            return false;
        }
        self.allowed_programs.contains(program)
    }
}

/// Evaluate cross-workspace access (D21):
/// - Same workspace → always allowed (subject to normal scope).
/// - Cross-workspace write → ALWAYS rejected.
/// - Cross-workspace read → allowed only when `cross_workspace_read == true`
///   AND the tool is in `CROSS_WORKSPACE_READ_TOOLS`.
pub fn allow_cross_workspace(
    caller_workspace: &str,
    target_workspace: &str,
    tool: &str,
    is_write: bool,
    cross_workspace_read: bool,
) -> bool {
    if caller_workspace == target_workspace {
        return true;
    }
    if is_write {
        return false;
    }
    cross_workspace_read && CROSS_WORKSPACE_READ_TOOLS.contains(&tool)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-policy-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn trusted_dir_and_symlink_project_root() {
        let base = temp_dir("trusted");
        let trusted = base.join("trusted");
        let project = trusted.join("app");
        let outside = base.join("outside");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // empty trusted_dirs → deny by default
        assert_eq!(
            validate_project_dir(&project, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // inside trusted → allowed
        let canon = validate_project_dir(&project, std::slice::from_ref(&trusted)).unwrap();
        assert_eq!(canon, std::fs::canonicalize(&project).unwrap());

        // outside trusted → rejected
        assert_eq!(
            validate_project_dir(&outside, std::slice::from_ref(&trusted)).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // symlink inside trusted pointing outside → rejected
        #[cfg(unix)]
        {
            let link = trusted.join("sneaky");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert_eq!(
                validate_project_dir(&link, std::slice::from_ref(&trusted)).unwrap_err(),
                PathPolicyError::UntrustedProjectDir
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn resolve_safe_path_rejects_traversal_symlink_ignored_and_untrusted() {
        let base = temp_dir("safe-path");
        let trusted = base.join("trusted");
        let project = trusted.join("proj");
        let outside = base.join("outside");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            project.join("src/main.rs"),
            "fn main() {}
",
        )
        .unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        let ignored = vec![
            ".git".into(),
            ".env".into(),
            "*.key".into(),
            "secrets/".into(),
        ];

        // legitimate read
        let ok = resolve_safe_path(
            &project,
            "src/main.rs",
            &ignored,
            false,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(ok.ends_with("src/main.rs"));

        // new file inside src/ for mutation in trusted dir → allowed
        let new_file = resolve_safe_path(
            &project,
            "src/new_mod.rs",
            &ignored,
            true,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(new_file.ends_with("src/new_mod.rs"));

        // mutation when trusted_dirs is empty → rejected
        assert_eq!(
            resolve_safe_path(&project, "src/main.rs", &ignored, true, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // path traversal & absolute path → rejected
        assert_eq!(
            resolve_safe_path(&project, "../outside/secret.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );
        assert_eq!(
            resolve_safe_path(&project, "/etc/passwd", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );

        // ignored paths → rejected
        assert_eq!(
            resolve_safe_path(&project, ".env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "sub/.env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "certs/tls.key", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "secrets/api.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );

        // symlink escape outside project root → rejected
        #[cfg(unix)]
        {
            let escape_link = project.join("src/escape.txt");
            std::os::unix::fs::symlink(outside.join("secret.txt"), &escape_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "src/escape.txt",
                    &ignored,
                    false,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );

            // directory symlink outside root + access to a new file inside it → rejected
            let dir_link = project.join("ext");
            std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "ext/new.txt",
                    &ignored,
                    true,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tool_policy_and_cross_workspace_d21() {
        let p = ToolPolicy::with_allowlist(["ticket.list", "ticket.create"]).deny("ticket.create");
        assert!(p.is_allowed("ticket.list"));
        assert!(!p.is_allowed("ticket.create")); // denylist wins
        assert!(!p.is_allowed("ticket.freeze")); // outside the allowlist

        // same workspace always allowed
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-a",
            "ticket.create",
            true,
            false
        ));
        // cross-workspace write always rejected even if flag is true
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            true,
            true
        ));
        // cross-workspace read without flag rejected
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            false
        ));
        // cross-workspace read with flag & limited tools allowed
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            true
        ));
        // cross-workspace read with non-read-only tool rejected
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "ticket.list",
            false,
            true
        ));
    }

    #[test]
    fn job_command_policy_default_deny_and_no_path_spoofing() {
        let default_pol = JobCommandPolicy::default();
        assert!(!default_pol.is_allowed("cargo"));
        assert!(!default_pol.is_allowed("sh"));

        let allow = JobCommandPolicy::with_allowlist(["cargo", "/usr/bin/rustc", "sh", "git"]);
        assert!(allow.is_allowed("cargo"));
        assert!(allow.is_allowed("/usr/bin/rustc"));
        // Shells and disk-mutating binaries remain forbidden even if listed
        assert!(!allow.is_allowed("sh"));
        assert!(!allow.is_allowed("/bin/sh"));
        assert!(!allow.is_allowed("git"));
        assert!(is_forbidden_job_program("rm"));
        assert!(is_forbidden_job_program("/usr/bin/sed"));
        assert!(is_forbidden_job_program("powershell.exe"));
        assert!(!is_forbidden_job_program("cargo"));
        // Bare allowlist entry must not allow path-spoofed binaries
        assert!(!allow.is_allowed("./cargo"));
        assert!(!allow.is_allowed("/tmp/cargo"));
        // Malformed input rejected
        assert!(!allow.is_allowed("cargo test"));
        assert!(!allow.is_allowed("cargo\n"));
        assert!(!allow.is_allowed("../cargo"));
    }
}
