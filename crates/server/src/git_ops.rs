//! Guarded Git operations for MCP tools (`git:read` / `git:write`, Fase 13 / D33 / T-13.2).
//!
//! Enforces workspace `project_dir` (`trusted_dir_projects`), safe relative paths,
//! non-empty commit messages, non-empty staged index on commit, and blocks
//! destructive force-push / discard flags by default.

use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use mcp_studio_core::queue::ToolFailure;
use serde_json::{Value, json};

use crate::tools::truncate_utf8_chars;

const MAX_GIT_STDOUT_BYTES: usize = 512 * 1024;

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

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<(i32, String, String), ToolFailure> {
    let out = Command::new("git")
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .current_dir(repo_dir)
        .output()
        .map_err(|e| ToolFailure::new("git_error", format!("failed to execute git: {e}")))?;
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
