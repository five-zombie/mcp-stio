//! Guarded Git operations for MCP tools (`git:read` / `git:write`, Fase 13 / D33 / T-13.2).
//!
//! Enforces workspace `project_dir` (`trusted_dir_projects`), safe relative paths,
//! non-empty commit messages, non-empty staged index on commit, and blocks
//! destructive force-push / discard flags by default.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use mcp_studio_core::queue::ToolFailure;
use serde::Serialize;
use serde_json::{Value, json};

use crate::tools::truncate_utf8_chars;

const MAX_GIT_STDOUT_BYTES: usize = 512 * 1024;
/// Custom local `.git/config` key storing the optional workspace organisation metadata.
pub const GIT_ORGANISATION_CONFIG_KEY: &str = "mcp-studio.organisation";

/// Validated per-workspace Git identity persisted directly in `<project_dir>/.git/config`
/// (single source of truth; no SQLite schema storage).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WorkspaceGitIdentity {
    pub name: String,
    pub email: String,
    pub organisation: String,
}

/// Snapshot read directly from `<project_dir>/.git/config` for Dashboard display and pre-fill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitIdentitySnapshot {
    pub project_dir_configured: bool,
    pub git_available: bool,
    pub is_repo: bool,
    pub name: String,
    pub email: String,
    pub organisation: String,
    pub configured: bool,
    pub error: Option<String>,
}

/// Outcome of ensuring `<project_dir>/.git` exists and matches the submitted Git identity on save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitSetupOutcome {
    pub ok: bool,
    pub git_initialized: bool,
    pub git_already_present: bool,
    pub config_updated: bool,
    pub identity: GitIdentitySnapshot,
    pub error: Option<String>,
}

enum GitExecError {
    NotFound(String),
    Io(String),
}

impl GitExecError {
    fn message(&self) -> &str {
        match self {
            Self::NotFound(m) | Self::Io(m) => m.as_str(),
        }
    }

    fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

/// Explicit result of mandatory path-scoped `auto_git_commit` after `buffer.commit` / `virtual.merge` (`T-44.7`, `D56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoGitCommitOutcome {
    pub committed: bool,
    pub commit_sha: Option<String>,
    pub error: Option<String>,
}

impl AutoGitCommitOutcome {
    pub fn disabled() -> Self {
        Self {
            committed: false,
            commit_sha: None,
            error: None,
        }
    }

    pub fn failed(err: impl Into<String>) -> Self {
        Self {
            committed: false,
            commit_sha: None,
            error: Some(err.into()),
        }
    }

    pub fn succeeded(sha: String) -> Self {
        Self {
            committed: true,
            commit_sha: Some(sha),
            error: None,
        }
    }
}

pub struct GitCtx<'a> {
    pub project_dir: &'a Path,
    pub trusted_dir_projects: &'a [PathBuf],
    pub ignored_paths: &'a [String],
    pub max_answer_chars: usize,
}

fn resolve_git_repo_dir(ctx: &GitCtx<'_>) -> Result<PathBuf, ToolFailure> {
    if ctx.project_dir.as_os_str().is_empty() {
        return Err(ToolFailure::new(
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    let canon_dir = if !ctx.trusted_dir_projects.is_empty() {
        mcp_studio_core::policy::validate_project_dir(ctx.project_dir, ctx.trusted_dir_projects)
            .map_err(|e| ToolFailure::new("untrusted_dir", e.to_string()))?
    } else {
        std::fs::canonicalize(ctx.project_dir)
            .map_err(|e| ToolFailure::new("io_error", format!("invalid project_dir: {e}")))?
    };

    let out = Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .current_dir(&canon_dir)
        .output()
        .map_err(|e| ToolFailure::new("git_error", format!("failed to run git: {e}")))?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return Err(ToolFailure::new(
            "not_a_git_repo",
            "workspace project_dir is not inside a Git work tree",
        ));
    }
    Ok(canon_dir)
}

pub fn normalize_rel_path(raw: &str) -> Result<String, ToolFailure> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid relative path '{raw}'"),
        ));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(ToolFailure::new(
            "scope_denied",
            format!("path '{raw}' must be relative to project root"),
        ));
    }
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".." {
                    return Err(ToolFailure::new(
                        "scope_denied",
                        format!("path traversal is rejected in '{raw}'"),
                    ));
                }
                if s == ".git" {
                    return Err(ToolFailure::new(
                        "scope_denied",
                        "access to .git internals is rejected",
                    ));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ToolFailure::new(
                    "scope_denied",
                    format!("disallowed path component in '{raw}'"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(ToolFailure::new("invalid_params", "path must not be empty"));
    }
    Ok(parts.join("/"))
}

fn validate_git_path(ctx: &GitCtx<'_>, raw: &str) -> Result<String, ToolFailure> {
    let norm = normalize_rel_path(raw)?;
    if mcp_studio_core::policy::is_ignored(&norm, ctx.ignored_paths) {
        return Err(ToolFailure::new(
            "scope_denied",
            format!("path '{norm}' is in workspace ignored_paths"),
        ));
    }
    Ok(norm)
}

fn validate_git_ref_name(raw: &str) -> Result<String, ToolFailure> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 120
        || name.starts_with('-')
        || name.contains('\0')
        || name.contains("..")
        || name.contains("@{")
        || name.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid git ref or branch name '{raw}'"),
        ));
    }
    Ok(name.to_string())
}

fn run_git_checked(repo_dir: &Path, args: &[&str]) -> Result<(i32, String, String), GitExecError> {
    let out = Command::new("git")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .current_dir(repo_dir)
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                GitExecError::NotFound(
                    "git binary is not installed or not found on PATH".to_string(),
                )
            } else {
                GitExecError::Io(format!("failed to execute git: {e}"))
            }
        })?;
    let code = out.status.code().unwrap_or(-1);
    let stdout_bytes = if out.stdout.len() > MAX_GIT_STDOUT_BYTES {
        &out.stdout[..MAX_GIT_STDOUT_BYTES]
    } else {
        &out.stdout
    };
    let stdout = String::from_utf8_lossy(stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Ok((code, stdout, stderr))
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<(i32, String, String), ToolFailure> {
    run_git_checked(repo_dir, args).map_err(|e| ToolFailure::new("git_error", e.message()))
}

fn validate_git_text_field(
    raw: &str,
    label: &str,
    required: bool,
    max_chars: usize,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(format!("{label} is required"))
        } else {
            Ok(String::new())
        };
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!("{label} must be at most {max_chars} characters"));
    }
    if trimmed.starts_with('-') {
        return Err(format!("{label} must not start with '-'"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(trimmed.to_string())
}

/// Validate mandatory `git_name` / `git_email` and optional `git_organisation` for local `.git/config`.
pub fn validate_git_identity(
    raw_name: &str,
    raw_email: &str,
    raw_organisation: Option<&str>,
) -> Result<WorkspaceGitIdentity, String> {
    let name = validate_git_text_field(raw_name, "git_name", true, 120)?;
    let email = validate_git_text_field(raw_email, "git_email", true, 254)?;
    if email.chars().any(char::is_whitespace) {
        return Err("git_email must not contain whitespace".to_string());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("git_email must be a valid email address".to_string());
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err("git_email must be a valid email address".to_string());
    }
    let organisation = validate_git_text_field(
        raw_organisation.unwrap_or(""),
        "git_organisation",
        false,
        120,
    )?;
    Ok(WorkspaceGitIdentity {
        name,
        email,
        organisation,
    })
}

fn read_local_git_keys(repo_dir: &Path) -> Result<WorkspaceGitIdentity, GitExecError> {
    let (code, stdout, stderr) = run_git_checked(
        repo_dir,
        &[
            "config",
            "--local",
            "-z",
            "--get-regexp",
            r"^(user\.(name|email)|mcp-studio\.organisation)$",
        ],
    )?;
    if code == 1 {
        return Ok(WorkspaceGitIdentity::default());
    }
    if code != 0 {
        let detail = if stderr.is_empty() {
            format!("exit code {code}")
        } else {
            stderr
        };
        return Err(GitExecError::Io(format!(
            "failed to read local .git/config: {detail}"
        )));
    }
    let mut id = WorkspaceGitIdentity::default();
    for entry in stdout.split('\0') {
        if entry.is_empty() {
            continue;
        }
        let Some((key, val)) = entry.split_once('\n') else {
            continue;
        };
        match key {
            "user.name" => id.name = val.to_string(),
            "user.email" => id.email = val.to_string(),
            GIT_ORGANISATION_CONFIG_KEY => id.organisation = val.to_string(),
            _ => {}
        }
    }
    Ok(id)
}

fn snapshot_error(
    project_dir_configured: bool,
    git_available: bool,
    is_repo: bool,
    msg: impl Into<String>,
) -> GitIdentitySnapshot {
    GitIdentitySnapshot {
        project_dir_configured,
        git_available,
        is_repo,
        name: String::new(),
        email: String::new(),
        organisation: String::new(),
        configured: false,
        error: Some(msg.into()),
    }
}

/// Read workspace Git identity directly from `<project_dir>/.git/config` without SQLite storage.
pub fn read_workspace_git_identity(
    project_dir: &str,
    project_dir_trusted: bool,
    trust_error: Option<&str>,
) -> GitIdentitySnapshot {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return GitIdentitySnapshot {
            project_dir_configured: false,
            git_available: true,
            is_repo: false,
            name: String::new(),
            email: String::new(),
            organisation: String::new(),
            configured: false,
            error: None,
        };
    }
    if !project_dir_trusted {
        return snapshot_error(
            true,
            true,
            false,
            trust_error.unwrap_or("project_dir is outside trusted_dir_projects"),
        );
    }
    let canon_dir = match std::fs::canonicalize(trimmed) {
        Ok(p) if p.is_dir() => p,
        Ok(_) => {
            return snapshot_error(true, true, false, "project_dir is not a directory");
        }
        Err(e) => {
            return snapshot_error(
                true,
                true,
                false,
                format!("project_dir is not accessible: {e}"),
            );
        }
    };

    if std::fs::symlink_metadata(canon_dir.join(".git")).is_err() {
        let git_check = run_git_checked(&canon_dir, &["--version"]);
        if let Err(e) = git_check {
            return snapshot_error(true, !e.is_not_found(), false, e.message().to_string());
        }
        return GitIdentitySnapshot {
            project_dir_configured: true,
            git_available: true,
            is_repo: false,
            name: String::new(),
            email: String::new(),
            organisation: String::new(),
            configured: false,
            error: None,
        };
    }

    match read_local_git_keys(&canon_dir) {
        Ok(id) => {
            let configured = !id.name.trim().is_empty() && !id.email.trim().is_empty();
            GitIdentitySnapshot {
                project_dir_configured: true,
                git_available: true,
                is_repo: true,
                name: id.name,
                email: id.email,
                organisation: id.organisation,
                configured,
                error: None,
            }
        }
        Err(e) => snapshot_error(true, !e.is_not_found(), true, e.message().to_string()),
    }
}

fn setup_failed(
    git_initialized: bool,
    git_already_present: bool,
    config_updated: bool,
    identity: GitIdentitySnapshot,
    err: impl Into<String>,
) -> GitSetupOutcome {
    let error = err.into();
    GitSetupOutcome {
        ok: false,
        git_initialized,
        git_already_present,
        config_updated,
        identity,
        error: Some(error),
    }
}

/// Ensure `<project_dir>/.git` exists (via `git init` without shell) and sync local
/// `user.name`, `user.email`, and optional `mcp-studio.organisation` when missing or different.
pub fn sync_workspace_git_identity(
    project_dir: &str,
    trusted_dirs: &[PathBuf],
    identity: &WorkspaceGitIdentity,
) -> GitSetupOutcome {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        let msg = "project_dir must be configured before initializing Git";
        return setup_failed(
            false,
            false,
            false,
            snapshot_error(false, true, false, msg),
            msg,
        );
    }
    let canon_dir = if !trusted_dirs.is_empty() {
        match mcp_studio_core::policy::validate_project_dir(Path::new(trimmed), trusted_dirs) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("project_dir validation failed: {e}");
                return setup_failed(
                    false,
                    false,
                    false,
                    snapshot_error(true, true, false, msg.clone()),
                    msg,
                );
            }
        }
    } else {
        match std::fs::canonicalize(trimmed) {
            Ok(p) if p.is_dir() => p,
            Ok(_) => {
                let msg = "project_dir is not a directory";
                return setup_failed(
                    false,
                    false,
                    false,
                    snapshot_error(true, true, false, msg),
                    msg,
                );
            }
            Err(e) => {
                let msg = format!("project_dir is not accessible: {e}");
                return setup_failed(
                    false,
                    false,
                    false,
                    snapshot_error(true, true, false, msg.clone()),
                    msg,
                );
            }
        }
    };

    let dot_git = canon_dir.join(".git");
    let (git_initialized, git_already_present) = if std::fs::symlink_metadata(&dot_git).is_ok() {
        (false, true)
    } else {
        match run_git_checked(&canon_dir, &["init"]) {
            Ok((0, _, _)) => (true, false),
            Ok((code, _, stderr)) => {
                let detail = if stderr.is_empty() {
                    format!("exit code {code}")
                } else {
                    stderr
                };
                let msg = format!("git init failed ({detail})");
                return setup_failed(
                    false,
                    false,
                    false,
                    snapshot_error(true, true, false, msg.clone()),
                    msg,
                );
            }
            Err(e) => {
                let msg = e.message().to_string();
                return setup_failed(
                    false,
                    false,
                    false,
                    snapshot_error(true, !e.is_not_found(), false, msg.clone()),
                    msg,
                );
            }
        }
    };

    let current = match read_local_git_keys(&canon_dir) {
        Ok(c) => c,
        Err(e) => {
            let msg = e.message().to_string();
            return setup_failed(
                git_initialized,
                git_already_present,
                false,
                snapshot_error(true, !e.is_not_found(), true, msg.clone()),
                msg,
            );
        }
    };

    let mut config_updated = false;
    let updates: [(&str, &str, &str); 3] = [
        ("user.name", current.name.as_str(), identity.name.as_str()),
        (
            "user.email",
            current.email.as_str(),
            identity.email.as_str(),
        ),
        (
            GIT_ORGANISATION_CONFIG_KEY,
            current.organisation.as_str(),
            identity.organisation.as_str(),
        ),
    ];
    for (key, cur, next) in updates {
        if cur == next {
            continue;
        }
        let res = if next.is_empty() {
            run_git_checked(&canon_dir, &["config", "--local", "--unset", key])
        } else {
            run_git_checked(&canon_dir, &["config", "--local", key, next])
        };
        match res {
            Ok((0, _, _)) => config_updated = true,
            Ok((code, _, stderr)) => {
                let detail = if stderr.is_empty() {
                    format!("exit code {code}")
                } else {
                    stderr
                };
                let msg = format!("git config --local {key} failed ({detail})");
                return setup_failed(
                    git_initialized,
                    git_already_present,
                    config_updated,
                    snapshot_error(true, true, true, msg.clone()),
                    msg,
                );
            }
            Err(e) => {
                let msg = e.message().to_string();
                return setup_failed(
                    git_initialized,
                    git_already_present,
                    config_updated,
                    snapshot_error(true, !e.is_not_found(), true, msg.clone()),
                    msg,
                );
            }
        }
    }

    let snapshot = match read_local_git_keys(&canon_dir) {
        Ok(id) => GitIdentitySnapshot {
            project_dir_configured: true,
            git_available: true,
            is_repo: true,
            configured: !id.name.trim().is_empty() && !id.email.trim().is_empty(),
            name: id.name,
            email: id.email,
            organisation: id.organisation,
            error: None,
        },
        Err(e) => {
            let msg = e.message().to_string();
            return setup_failed(
                git_initialized,
                git_already_present,
                config_updated,
                snapshot_error(true, !e.is_not_found(), true, msg.clone()),
                msg,
            );
        }
    };

    GitSetupOutcome {
        ok: true,
        git_initialized,
        git_already_present,
        config_updated,
        identity: snapshot,
        error: None,
    }
}

pub fn handle_git_read(ctx: &GitCtx<'_>, tool: &str, args: &Value) -> Result<Value, ToolFailure> {
    let repo_dir = resolve_git_repo_dir(ctx)?;

    match tool {
        "git.status" => {
            let (code, stdout, stderr) =
                run_git(&repo_dir, &["status", "--porcelain=v2", "--branch"])?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let mut branch = String::new();
            let mut oid = String::new();
            let mut upstream: Option<String> = None;
            let mut staged = Vec::new();
            let mut unstaged = Vec::new();
            let mut untracked = Vec::new();

            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("# branch.head ") {
                    branch = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("# branch.oid ") {
                    oid = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("# branch.upstream ") {
                    upstream = Some(rest.trim().to_string());
                } else if let Some(rest) = line.strip_prefix("? ") {
                    untracked.push(rest.trim().to_string());
                } else if line.starts_with("1 ") || line.starts_with("2 ") {
                    let parts: Vec<&str> = line.splitn(9, ' ').collect();
                    if parts.len() == 9 {
                        let xy = parts[1].as_bytes();
                        let x = xy.first().copied().unwrap_or(b'.');
                        let y = xy.get(1).copied().unwrap_or(b'.');
                        let path_part = parts[8].split('\t').next().unwrap_or(parts[8]).to_string();
                        if x != b'.' {
                            staged.push(json!({ "path": path_part.clone(), "code": (x as char).to_string() }));
                        }
                        if y != b'.' {
                            unstaged.push(
                                json!({ "path": path_part, "code": (y as char).to_string() }),
                            );
                        }
                    }
                }
            }

            Ok(json!({
                "branch": branch,
                "oid": oid,
                "upstream": upstream,
                "clean": staged.is_empty() && unstaged.is_empty() && untracked.is_empty(),
                "staged": staged,
                "unstaged": unstaged,
                "untracked": untracked,
            }))
        }
        "git.diff" => {
            let staged = args
                .get("staged")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let rel_path = match args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => Some(validate_git_path(ctx, p)?),
                None => None,
            };
            let max_chars = args
                .get("max_chars")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(256, ctx.max_answer_chars.max(256)))
                .unwrap_or_else(|| ctx.max_answer_chars.max(1024));

            let mut cmd_args: Vec<&str> = vec!["diff", "--no-color"];
            if staged {
                cmd_args.push("--cached");
            }
            if let Some(ref p) = rel_path {
                cmd_args.push("--");
                cmd_args.push(p.as_str());
            }
            let (code, stdout, stderr) = run_git(&repo_dir, &cmd_args)?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let (bounded, truncated) = truncate_utf8_chars(&stdout, max_chars);
            Ok(json!({
                "staged": staged,
                "path": rel_path,
                "diff": bounded,
                "truncated": truncated,
            }))
        }
        "git.log" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 50);
            let limit_str = limit.to_string();
            let ref_name = match args
                .get("ref")
                .or_else(|| args.get("ref_name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(r) => Some(validate_git_ref_name(r)?),
                None => None,
            };
            let rel_path = match args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => Some(validate_git_path(ctx, p)?),
                None => None,
            };

            let mut cmd_args: Vec<&str> = vec![
                "log",
                "-n",
                limit_str.as_str(),
                "--pretty=format:%H%x09%h%x09%an%x09%at%x09%s",
            ];
            if let Some(ref r) = ref_name {
                cmd_args.push(r.as_str());
            }
            if let Some(ref p) = rel_path {
                cmd_args.push("--");
                cmd_args.push(p.as_str());
            }
            let (code, stdout, stderr) = run_git(&repo_dir, &cmd_args)?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let commits: Vec<Value> = stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|line| {
                    let cols: Vec<&str> = line.splitn(5, '\t').collect();
                    if cols.len() == 5 {
                        Some(json!({
                            "hash": cols[0],
                            "short_hash": cols[1],
                            "author": cols[2],
                            "timestamp": cols[3].parse::<i64>().unwrap_or(0),
                            "subject": cols[4],
                        }))
                    } else {
                        None
                    }
                })
                .collect();
            Ok(json!({ "commits": commits, "count": commits.len() }))
        }
        "git.branch_list" => {
            let (code, stdout, stderr) = run_git(
                &repo_dir,
                &[
                    "branch",
                    "-a",
                    "--format=%(HEAD)%09%(refname:short)%09%(upstream:short)",
                ],
            )?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let mut current_branch: Option<String> = None;
            let mut branches = Vec::new();
            for line in stdout.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let cols: Vec<&str> = line.splitn(3, '\t').collect();
                let is_cur = cols.first().is_some_and(|c| c.trim() == "*");
                let name = cols.get(1).map(|s| s.trim()).unwrap_or("");
                let upstream = cols.get(2).map(|s| s.trim()).filter(|s| !s.is_empty());
                if is_cur && !name.is_empty() {
                    current_branch = Some(name.to_string());
                }
                branches.push(json!({
                    "name": name,
                    "current": is_cur,
                    "upstream": upstream,
                }));
            }
            Ok(json!({
                "current": current_branch,
                "branches": branches,
            }))
        }
        other => Err(ToolFailure::new(
            "tool_not_found",
            format!("unknown git read tool '{other}'"),
        )),
    }
}

pub fn handle_git_write(
    ctx: &GitCtx<'_>,
    tool: &str,
    args: &Value,
) -> Result<(Value, Value), ToolFailure> {
    let repo_dir = resolve_git_repo_dir(ctx)?;

    match tool {
        "git.add" => {
            let all_tracked = args
                .get("all_tracked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let raw_paths: Vec<String> = args
                .get("paths")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            if !all_tracked && raw_paths.is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "paths (non-empty) or all_tracked=true is required for git.add",
                ));
            }

            if all_tracked {
                let (code, _out, stderr) = run_git(&repo_dir, &["add", "-u"])?;
                if code != 0 {
                    return Err(ToolFailure::new("git_error", stderr));
                }
                let meta = json!({ "mode": "all_tracked" });
                return Ok((json!({ "staged": true, "mode": "all_tracked" }), meta));
            }

            let mut norm_paths = Vec::with_capacity(raw_paths.len());
            for rp in &raw_paths {
                norm_paths.push(validate_git_path(ctx, rp)?);
            }
            let mut cmd_args: Vec<&str> = vec!["add", "--"];
            for p in &norm_paths {
                cmd_args.push(p.as_str());
            }
            let (code, _out, stderr) = run_git(&repo_dir, &cmd_args)?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let meta = json!({ "paths": norm_paths });
            Ok((json!({ "staged": true, "paths": norm_paths }), meta))
        }
        "git.commit" => {
            let message = args
                .get("message")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolFailure::new("invalid_params", "commit message is required"))?;
            let signoff = args
                .get("signoff")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let (staged_code, _out, _err) = run_git(&repo_dir, &["diff", "--cached", "--quiet"])?;
            if staged_code == 0 {
                return Err(ToolFailure::new(
                    "nothing_staged",
                    "no staged changes to commit; run git.add first",
                ));
            }

            let mut cmd_args = vec!["commit"];
            if signoff {
                cmd_args.push("--signoff");
            }
            cmd_args.push("-m");
            cmd_args.push(message);
            let (code, _out, stderr) = run_git(&repo_dir, &cmd_args)?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let (_, rev_out, _) = run_git(&repo_dir, &["rev-parse", "HEAD"])?;
            let (_, br_out, _) = run_git(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])?;
            let hash = rev_out.trim().to_string();
            let branch = br_out.trim().to_string();
            let meta = json!({ "commit_hash": hash, "branch": branch, "subject": message });
            Ok((
                json!({
                    "committed": true,
                    "commit_hash": hash,
                    "branch": branch,
                    "subject": message,
                }),
                meta,
            ))
        }
        "git.branch_create" => {
            let raw_name = args
                .get("name")
                .or_else(|| args.get("branch"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| ToolFailure::new("invalid_params", "branch name is required"))?;
            let branch = validate_git_ref_name(raw_name)?;
            let from_ref = match args
                .get("from_ref")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(r) => Some(validate_git_ref_name(r)?),
                None => None,
            };
            let do_checkout = args
                .get("checkout")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let mut cmd_args: Vec<&str> = if do_checkout {
                vec!["checkout", "-b", branch.as_str()]
            } else {
                vec!["branch", branch.as_str()]
            };
            if let Some(ref r) = from_ref {
                cmd_args.push(r.as_str());
            }
            let (code, _out, stderr) = run_git(&repo_dir, &cmd_args)?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let meta = json!({ "branch": branch, "from_ref": from_ref, "checkout": do_checkout });
            Ok((
                json!({
                    "created": true,
                    "branch": branch,
                    "checked_out": do_checkout,
                }),
                meta,
            ))
        }
        "git.checkout" => {
            if args.get("force").and_then(|v| v.as_bool()) == Some(true) {
                return Err(ToolFailure::new(
                    "destructive_op_rejected",
                    "force checkout is rejected by safety policy",
                ));
            }
            let raw_target = args
                .get("target")
                .or_else(|| args.get("branch"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", "target branch or ref is required")
                })?;
            let target = validate_git_ref_name(raw_target)?;
            let (code, _out, stderr) = run_git(&repo_dir, &["checkout", target.as_str()])?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let meta = json!({ "target": target });
            Ok((json!({ "checked_out": true, "target": target }), meta))
        }
        "git.push" => {
            if args.get("force").and_then(|v| v.as_bool()) == Some(true) {
                return Err(ToolFailure::new(
                    "destructive_op_rejected",
                    "force push is rejected by safety policy",
                ));
            }
            let remote = validate_git_ref_name(
                args.get("remote")
                    .and_then(|v| v.as_str())
                    .unwrap_or("origin"),
            )?;
            let branch = match args
                .get("branch")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(b) => validate_git_ref_name(b)?,
                None => {
                    let (_, br_out, _) =
                        run_git(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])?;
                    validate_git_ref_name(br_out.trim())?
                }
            };
            let allow_protected = args
                .get("allow_protected_push")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if matches!(branch.as_str(), "main" | "master") && !allow_protected {
                return Err(ToolFailure::new(
                    "protected_branch_denied",
                    format!("pushing directly to '{branch}' requires allow_protected_push=true"),
                ));
            }
            let (code, _out, stderr) =
                run_git(&repo_dir, &["push", remote.as_str(), branch.as_str()])?;
            if code != 0 {
                return Err(ToolFailure::new("git_error", stderr));
            }
            let meta = json!({ "remote": remote, "branch": branch });
            Ok((
                json!({ "pushed": true, "remote": remote, "branch": branch }),
                meta,
            ))
        }
        other => Err(ToolFailure::new(
            "tool_not_found",
            format!("unknown git write tool '{other}'"),
        )),
    }
}

/// Inspect `git status --porcelain=v1 -z -- <paths...>` output and return any paths that
/// already have staged index changes or unmerged conflict states before `auto_git_commit` runs.
fn find_preexisting_staged_conflicts(raw_porcelain_z: &[u8]) -> Vec<String> {
    let mut conflicts = Vec::new();
    let mut entries = raw_porcelain_z.split(|&b| b == 0);
    while let Some(rec) = entries.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let x = rec[0];
        let y = rec[1];
        let path = String::from_utf8_lossy(&rec[3..]).into_owned();
        if matches!(x, b'R' | b'C') {
            // Rename/copy records carry an additional NUL-terminated source path entry.
            if entries.next().is_none() {
                break;
            }
        }
        let has_staged = x != b' ' && x != b'?';
        let is_unmerged =
            x == b'U' || y == b'U' || (x == b'A' && y == b'A') || (x == b'D' && y == b'D');
        if (has_staged || is_unmerged) && !conflicts.contains(&path) {
            conflicts.push(path);
        }
    }
    conflicts
}

/// Execute mandatory path-scoped `git add -- <paths>` + `git commit --only -m <comment> -- <paths>` (`D56`)
/// strictly via `Command::new("git")` argument arrays (never a shell, never `git add -A`, never `git push`).
///
/// Must be called strictly AFTER `buffer.commit` passes all gates and `publish_atomic` succeeds,
/// and strictly OUTSIDE `self.db` and `self.virtual_editor` locks (`T-44.7`).
pub fn auto_git_commit_paths(
    ctx: &GitCtx<'_>,
    paths: &[String],
    comment: &str,
) -> AutoGitCommitOutcome {
    let msg = comment.trim();
    if msg.is_empty() {
        return AutoGitCommitOutcome::failed("auto_git_commit requires a non-empty commit comment");
    }
    if paths.is_empty() {
        return AutoGitCommitOutcome::failed("no committed paths to stage for auto_git_commit");
    }

    let mut unique_paths = BTreeSet::new();
    for raw in paths {
        match validate_git_path(ctx, raw) {
            Ok(norm) => {
                unique_paths.insert(norm);
            }
            Err(e) => {
                return AutoGitCommitOutcome::failed(format!(
                    "path validation failed for '{raw}': {}",
                    e.message
                ));
            }
        }
    }
    let norm_paths: Vec<String> = unique_paths.into_iter().collect();

    let repo_dir = match resolve_git_repo_dir(ctx) {
        Ok(d) => d,
        Err(e) => return AutoGitCommitOutcome::failed(e.message),
    };

    // Fail-safe if any target path already has staged changes from another user/process.
    let mut status_args: Vec<&str> = vec!["status", "--porcelain=v1", "-z", "--"];
    for p in &norm_paths {
        status_args.push(p.as_str());
    }
    let status_out = match Command::new("git")
        .args(&status_args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .current_dir(&repo_dir)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return AutoGitCommitOutcome::failed(format!("failed to run git status: {e}"));
        }
    };
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr)
            .trim()
            .to_string();
        return AutoGitCommitOutcome::failed(format!("git status failed: {stderr}"));
    }
    let staged_conflicts = find_preexisting_staged_conflicts(&status_out.stdout);
    if !staged_conflicts.is_empty() {
        return AutoGitCommitOutcome::failed(format!(
            "staged conflict: path(s) [{}] already have staged changes in the git index",
            staged_conflicts.join(", ")
        ));
    }

    let has_head = match run_git(&repo_dir, &["rev-parse", "--verify", "--quiet", "HEAD"]) {
        Ok((code, _, _)) => code == 0,
        Err(e) => return AutoGitCommitOutcome::failed(e.message),
    };

    // Stage strictly the ticket's published/deleted paths (never `git add -A`).
    let mut add_args: Vec<&str> = vec!["add", "--"];
    for p in &norm_paths {
        add_args.push(p.as_str());
    }
    match run_git(&repo_dir, &add_args) {
        Ok((0, _, _)) => {}
        Ok((code, _, stderr)) => {
            return AutoGitCommitOutcome::failed(format!("git add failed (exit {code}): {stderr}"));
        }
        Err(e) => return AutoGitCommitOutcome::failed(e.message),
    }

    // Confirm there is a real staged change on the committed paths.
    let mut diff_args: Vec<&str> = vec!["diff", "--cached", "--quiet", "--"];
    for p in &norm_paths {
        diff_args.push(p.as_str());
    }
    match run_git(&repo_dir, &diff_args) {
        Ok((0, _, _)) => {
            return AutoGitCommitOutcome::failed(
                "no git changes to commit for the published ticket paths",
            );
        }
        Ok((1, _, _)) => {}
        Ok((code, _, stderr)) => {
            return AutoGitCommitOutcome::failed(format!(
                "git diff --cached check failed (exit {code}): {stderr}"
            ));
        }
        Err(e) => return AutoGitCommitOutcome::failed(e.message),
    }

    // Commit strictly the scoped paths (`--only`), leaving unrelated staged/unstaged user edits untouched.
    let mut commit_args: Vec<&str> = vec!["commit", "--only", "-m", msg, "--"];
    for p in &norm_paths {
        commit_args.push(p.as_str());
    }
    match run_git(&repo_dir, &commit_args) {
        Ok((0, _, _)) => {}
        Ok((code, stdout, stderr)) => {
            // Unstage only the paths we just staged so a failed hook does not leave stale index conflicts.
            let mut rollback_note = String::new();
            let mut reset_args: Vec<&str> = if has_head {
                vec!["reset", "-q", "HEAD", "--"]
            } else {
                vec!["rm", "--cached", "-q", "--ignore-unmatch", "--"]
            };
            for p in &norm_paths {
                reset_args.push(p.as_str());
            }
            match run_git(&repo_dir, &reset_args) {
                Ok((0, _, _)) => {}
                Ok((rc, _, rerr)) => {
                    rollback_note = format!(" (unstage cleanup exit {rc}: {rerr})");
                }
                Err(re) => {
                    rollback_note = format!(" (unstage cleanup error: {})", re.message);
                }
            }
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                format!("exit code {code}")
            };
            return AutoGitCommitOutcome::failed(format!(
                "git commit failed (exit {code}): {detail}{rollback_note}"
            ));
        }
        Err(e) => return AutoGitCommitOutcome::failed(e.message),
    }

    match run_git(&repo_dir, &["rev-parse", "HEAD"]) {
        Ok((0, sha_out, _)) => {
            let sha = sha_out.trim().to_string();
            if sha.is_empty() {
                AutoGitCommitOutcome::failed("git rev-parse HEAD returned an empty commit SHA")
            } else {
                AutoGitCommitOutcome::succeeded(sha)
            }
        }
        Ok((code, _, stderr)) => AutoGitCommitOutcome::failed(format!(
            "git commit succeeded but rev-parse HEAD failed (exit {code}): {stderr}"
        )),
        Err(e) => AutoGitCommitOutcome::failed(e.message),
    }
}
