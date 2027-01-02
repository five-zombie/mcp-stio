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

/// Limited read-only tools allowed for cross-workspace reads (D21 / AUD-17).
mod dsl;
mod quota;
mod session_guard;
mod stack_detect;
#[cfg(test)]
mod tests;

pub use crate::commit_parity::DEFAULT_MAX_PARITY_EXEMPT_RETRIES;
pub use dsl::{
    MAX_POLICY_DSL_RULES, MAX_POLICY_PATTERN_LEN, PolicyConditions, PolicyContext, PolicyDecision,
    PolicyDslError, PolicyEffect, PolicyEvalMode, PolicyRule, PolicyRuleSet, UtcTimeWindow,
    glob_match, parse_policy_dsl,
};
pub use quota::{
    QuotaTracker, QuotaUsageSnapshot, QuotaViolation, WorkspaceQuotaConfig, estimate_cost_micros,
    estimate_tokens, utc_bucket_day,
};
pub use session_guard::{
    DEFAULT_MAX_CONSECUTIVE_ERRORS, DEFAULT_MAX_IDENTICAL_CALLS, DEFAULT_MAX_TRACKED_SESSIONS,
    DEFAULT_SESSION_GUARD_COOLDOWN_MS, DEFAULT_SESSION_GUARD_WINDOW_MS,
    DEFAULT_SESSION_MAX_CALLS_PER_MINUTE, SessionBreakerStatus, SessionGuardConfig,
    SessionGuardReason, SessionGuardTracker, SessionGuardViolation, fingerprint_tool_args,
    is_guided_rejection_exempt,
};
pub use stack_detect::{DetectedStack, detect_project_stack};

pub const CROSS_WORKSPACE_READ_TOOLS: &[&str] = &[
    "file.read",
    "file.list",
    "code.grep",
    "symbol.list",
    "symbol.find",
    "symbol.references",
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

/// Load non-comment, non-negated patterns from `<project_root>/.gitignore` (AUD-17).
///
/// Missing `.gitignore` (`ErrorKind::NotFound`) returns `Ok(Vec::new())`; all other I/O
/// errors are propagated so callers fail closed instead of dropping exclusions silently.
pub fn load_gitignore_patterns(project_root: &Path) -> std::io::Result<Vec<String>> {
    let gitignore_path = project_root.join(".gitignore");
    let raw = match std::fs::read_to_string(gitignore_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let cleaned = trimmed.trim_start_matches("./").trim_matches('/');
        if !cleaned.is_empty() {
            out.push(cleaned.to_string());
        }
    }
    Ok(out)
}

/// Parse workspace `ignored_paths_json` into ignore patterns.
///
/// Empty or whitespace-only input returns `Ok(Vec::new())`; invalid JSON returns an error
/// so callers fail closed instead of silently dropping path exclusions.
pub fn parse_ignored_paths_json(raw: &str) -> Result<Vec<String>, serde_json::Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<String>>(trimmed)
}

/// Merge workspace `ignored_paths` with optional `.gitignore` patterns (deduplicated).
///
/// Propagates I/O errors from reading `.gitignore` (other than `NotFound`) so callers
/// fail closed instead of silently dropping path exclusions.
pub fn effective_read_exclusions(
    project_root: &Path,
    ignored_paths: &[String],
    respect_gitignore: bool,
) -> std::io::Result<Vec<String>> {
    let mut out: Vec<String> = ignored_paths
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if respect_gitignore {
        for p in load_gitignore_patterns(project_root)? {
            if !out.iter().any(|existing| existing == &p) {
                out.push(p);
            }
        }
    }
    Ok(out)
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
